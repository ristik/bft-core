package cmd

import (
	"bytes"
	"context"
	"crypto"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/unicitynetwork/bft-go-base/types"
)

// Leaving the committee: when may the operator stop the nodes (#1505)?
//
// `validator exit` sends the retirement; the nodes must keep running until the committee that still expects them is gone. The rehearsal
// stage vr-joiner-exit checked that in the harness only (deploy/testnet/vr_late_joiner.py), which left the operator with no answer from
// the shipped tool. This file gives one, from data the validator already verifies:
//
//  1. this validator is out of the installed committees. The root's own leave check (#1493) walks the trust bases this root installed and
//     names the first epoch that dropped it; a root that is still a member is refused. The shard committee comes from the certified
//     shard configuration (PartitionDescriptionRecord) of the epoch the execution node's newest certificate is of: the certificate commits
//     that configuration's hash, so a configuration the root served cannot be another one.
//  2. the successor epoch has made progress: a verified UnicityCertificate of the epoch that dropped this root or a later one (the
//     successor committee's first root QC), and a certified shard round under the configuration of item 1.
//  3. no duty of this validator is open. Its shard node's votes are owed while the certified shard configuration still lists it (item 1);
//     its handoff endorsement (#1493, ADR-0006) is owed only for a Prepare that has not become an epoch, so a certified successor epoch
//     means none is open; and a post-handoff endorsement under #1504's final signing falls to the committee that certified the round in
//     item 2, not to this one.
//
// Nothing here is a consensus rule and nothing reads a field an RPC merely claims: every fact is a certificate verified with the trust
// this validator derived itself, or a hash that certificate commits. Stake custody is untouched: claims stay with `validator claim`.
// Everything is a read; `exit --check-stop` sends no transaction.

const (
	// stopPollInterval is how long the wait sits between two checks. A check reads the leave endpoint, the execution node and one shard
	// configuration, and its own requests are bounded.
	stopPollInterval = 10 * time.Second
	// stopAttemptTimeout bounds one check, so a wait cannot stall on one slow endpoint.
	stopAttemptTimeout = leaveCheckTimeout + 20*time.Second
	// evmPartition is the partition of the execution shard a validator serves (the one validateParentUC verifies too).
	evmPartition = types.PartitionID(8)
)

// The reasons `--check-stop` says it is waiting for. They are stable: scripts and the report name them.
const (
	stopReasonRootCommittee   = "root-committee"      // this root is still in an installed root committee
	stopReasonShardCommittee  = "shard-committee"     // the certified shard configuration still lists this validator's shard node
	stopReasonSuccessorRootQC = "successor-root-qc"   // no verified certificate of the epoch that dropped this root or a later one
	stopReasonShardAck        = "successor-shard-ack" // no certified shard round under the successor configuration was found
	stopReasonShardNode       = "shard-node"          // this validator's shard node id is unknown, so membership cannot be decided
	stopReasonRead            = "read"                // a read failed or answered something that cannot be trusted
)

// errNotSafe is returned while the nodes have to keep running.
var errNotSafe = errors.New("do not stop the nodes")

// stopWaiting is one thing the answer still waits for, with the reason in words.
type stopWaiting struct {
	Code   string `json:"code"`
	Reason string `json:"reason"`
}

// stopRootQC is the successor committee's first certified root round.
type stopRootQC struct {
	Epoch uint64 `json:"rootEpoch"`
	Round uint64 `json:"rootRound"`
}

// stopShardAck is a certified shard round under the configuration that no longer lists this validator.
type stopShardAck struct {
	Epoch uint64 `json:"shardEpoch"`
	Round uint64 `json:"shardRound"`
	Conf  string `json:"shardConfHash"` // the certified configuration's hash, as the certificate commits it
}

// stopVerdict is the operator's one answer: safe, with the facts behind it, or the reasons it is not.
type stopVerdict struct {
	Safe bool `json:"safeToStop"`
	// LeftAfterEpoch is the first root epoch this validator is not part of (0 when it is still a member).
	LeftAfterEpoch uint64 `json:"leftAfterRootEpoch"`
	// RootNode is the root node id the leave check answered for: this validator's own.
	RootNode string `json:"rootNode,omitempty"`
	// RootQC and ShardAck are set once the successor epoch has made the progress they name.
	RootQC   *stopRootQC   `json:"successorRootQC,omitempty"`
	ShardAck *stopShardAck `json:"successorShardAck,omitempty"`
	// ShardNode is the nod id the shard-committee check used, so the answer can be audited.
	ShardNode  string        `json:"shardNode,omitempty"`
	WaitingFor []stopWaiting `json:"waitingFor,omitempty"`
}

// stopParticipant names this validator in the two committees. A missing ShardNodeID is reported, never guessed.
type stopParticipant struct {
	RootNodeID  string
	ShardNodeID string
	// ShardNodeErr is why the shard node id is unknown; it is reported with the reason, never swallowed.
	ShardNodeErr error
}

// stopEvidence is what the reads of one check produced, errors included, so that every "not yet" keeps its reason.
type stopEvidence struct {
	Left    leaveResponse
	LeftErr error

	UC    *signedUCView
	UCErr error

	Conf     *types.PartitionDescriptionRecord
	ConfHash []byte
	ConfErr  error
}

// evaluateStop decides the answer. It is pure, so each reason and the final "safe" are tested without a network.
func evaluateStop(p stopParticipant, ev stopEvidence) stopVerdict {
	v := stopVerdict{ShardNode: p.ShardNodeID}
	waiting := func(code, format string, args ...any) {
		v.WaitingFor = append(v.WaitingFor, stopWaiting{Code: code, Reason: fmt.Sprintf(format, args...)})
	}
	if ev.LeftErr != nil {
		if errors.Is(ev.LeftErr, errNotLeft) {
			waiting(stopReasonRootCommittee, "%v", ev.LeftErr)
		} else {
			waiting(stopReasonRead, "the root's own leave check could not be read: %v", ev.LeftErr)
		}
		return v
	}
	v.LeftAfterEpoch, v.RootNode = ev.Left.Epoch, ev.Left.NodeID
	if ev.Left.Epoch == 0 {
		waiting(stopReasonRootCommittee, "this root is still in the installed root committee (the leave check named no epoch without it)")
		return v
	}
	// (2) the successor epoch's first root QC: a certificate of that epoch verified with the trust this validator derived.
	switch {
	case ev.UCErr != nil:
		waiting(stopReasonRead, "the execution node's verified certificate could not be read: %v", ev.UCErr)
		return v
	case ev.UC == nil || ev.UC.RootEpoch < ev.Left.Epoch:
		waiting(stopReasonSuccessorRootQC, "a certified root round of root epoch %d or later (the successor committee's first QC)", ev.Left.Epoch)
		return v
	}
	v.RootQC = &stopRootQC{Epoch: ev.UC.RootEpoch, Round: ev.UC.RootRound}
	// (1) the shard committee and (2) the shard's acknowledgement of it: a certified shard round under a configuration the certificate
	// commits and that no longer lists this validator's shard node.
	switch {
	case ev.ConfErr != nil:
		waiting(stopReasonRead, "the certified shard configuration of epoch %d could not be read: %v", ev.UC.ShardEpoch, ev.ConfErr)
		return v
	case ev.Conf == nil:
		waiting(stopReasonShardAck, "a certified shard round of epoch %d under the configuration that no longer lists this validator", ev.UC.ShardEpoch)
		return v
	case !bytes.Equal(ev.ConfHash, ev.UC.ShardConfHash):
		waiting(stopReasonRead, "the shard configuration the root served for epoch %d is not the certified one (hash %x, the certificate commits %x)",
			ev.UC.ShardEpoch, ev.ConfHash, ev.UC.ShardConfHash)
		return v
	case p.ShardNodeID == "":
		if p.ShardNodeErr != nil {
			waiting(stopReasonShardNode, "this validator's shard node id could not be read, so the certified shard configuration cannot be checked for it: %v", p.ShardNodeErr)
		} else {
			waiting(stopReasonShardNode, "this validator's shard node id: without it the certified shard configuration cannot be checked for it (pass --shard-node)")
		}
		return v
	}
	for _, validator := range ev.Conf.Validators {
		if validator != nil && validator.NodeID == p.ShardNodeID {
			waiting(stopReasonShardCommittee, "the certified shard configuration of epoch %d still lists this validator's shard node %s, so it owes its votes",
				ev.Conf.Epoch, p.ShardNodeID)
			return v
		}
	}
	v.ShardAck = &stopShardAck{Epoch: ev.UC.ShardEpoch, Round: ev.UC.ShardRound, Conf: fmt.Sprintf("%x", ev.ConfHash)}
	v.Safe = len(v.WaitingFor) == 0
	return v
}

// stopSources are the authenticated reads of one check, injectable so the wait can be tested without endpoints.
type stopSources struct {
	leave     func(context.Context) (leaveResponse, error)
	successor func(context.Context) (*signedUCView, error)
	shardConf func(context.Context, uint64) (*types.PartitionDescriptionRecord, []byte, error)
}

// checkStopOnce runs one check.
func checkStopOnce(ctx context.Context, src stopSources, p stopParticipant) stopVerdict {
	var ev stopEvidence
	ev.Left, ev.LeftErr = src.leave(ctx)
	if ev.LeftErr == nil && ev.Left.Epoch != 0 {
		ev.UC, ev.UCErr = src.successor(ctx)
		if ev.UCErr == nil && ev.UC != nil && ev.UC.RootEpoch >= ev.Left.Epoch {
			ev.Conf, ev.ConfHash, ev.ConfErr = src.shardConf(ctx, ev.UC.ShardEpoch)
		}
	}
	return evaluateStop(p, ev)
}

// runStopCheck asks until the answer is safe, then once more never: wait bounds the whole wait (0 asks once) and interval the pause.
func runStopCheck(ctx context.Context, src stopSources, p stopParticipant, wait, interval time.Duration, progress io.Writer) (stopVerdict, error) {
	if interval <= 0 {
		interval = stopPollInterval
	}
	deadline := time.Now().Add(wait)
	for {
		attempt, cancel := context.WithTimeout(ctx, stopAttemptTimeout)
		v := checkStopOnce(attempt, src, p)
		cancel()
		if v.Safe {
			return v, nil
		}
		if err := ctx.Err(); err != nil {
			return v, err
		}
		if wait <= 0 || !time.Now().Add(interval).Before(deadline) {
			return v, fmt.Errorf("%w: %s", errNotSafe, strings.Join(v.waiting(), "; "))
		}
		if progress != nil {
			fmt.Fprintf(progress, "not yet (checked %s): %s\n", time.Now().Format(time.RFC3339), strings.Join(v.waiting(), "; "))
		}
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return v, ctx.Err()
		case <-timer.C:
		}
	}
}

// waiting renders the reasons as one line.
func (v stopVerdict) waiting() []string {
	out := make([]string, 0, len(v.WaitingFor))
	for _, w := range v.WaitingFor {
		out = append(out, w.Reason)
	}
	return out
}

// text is the answer for the operator: one line, with the facts behind it.
func (v stopVerdict) text(w io.Writer) error {
	if !v.Safe {
		_, err := fmt.Fprintf(w, "not safe to stop yet: %s\n", strings.Join(v.waiting(), "; "))
		return err
	}
	_, err := fmt.Fprintf(w, "the nodes of root %s can be stopped: it left after root epoch %d, root round %d of epoch %d is certified, and the shard "+
		"certified round %d under the configuration of epoch %d (hash %s), which no longer lists shard node %s; no duty of this validator is open.\n",
		v.RootNode, v.LeftAfterEpoch, v.RootQC.Round, v.RootQC.Epoch, v.ShardAck.Round, v.ShardAck.Epoch, v.ShardAck.Conf, v.ShardNode)
	return err
}

// httpStopSources are the reads of a live check on the validator's own root and execution endpoints.
func httpStopSources(root, execution string) stopSources {
	root = strings.TrimRight(root, "/")
	exec := ethExecution{url: execution, client: &http.Client{Timeout: 3 * time.Second}}
	return stopSources{
		leave: func(ctx context.Context) (leaveResponse, error) {
			var left leaveResponse
			err := handoffPost(ctx, &http.Client{Timeout: leaveCheckTimeout + 5*time.Second}, root+leavePath, []byte("{}"), &left)
			return left, err
		},
		successor: func(ctx context.Context) (*signedUCView, error) {
			return findLastSignedUC(ctx, exec, root, "", 0)
		},
		shardConf: func(ctx context.Context, epoch uint64) (*types.PartitionDescriptionRecord, []byte, error) {
			var conf types.PartitionDescriptionRecord
			req := q3ShardConfRequest{Partition: uint32(evmPartition), Epoch: epoch}
			if err := firstPost(ctx, []string{root}, "/api/v1/q3/shard-conf", req, &conf); err != nil {
				return nil, nil, err
			}
			hash, err := conf.Hash(crypto.SHA256)
			if err != nil {
				return nil, nil, err
			}
			return &conf, hash, nil
		},
	}
}

// stopFlags are where `validator exit --check-stop` and `validator status --stop-check` look for their endpoints.
type stopFlags struct {
	RootRPC      string
	ExecutionRPC string
	ShardNode    string
}

// stopShardNode is this validator's shard node id: the flag, else the EVM node id VR binds to the configured identity. VR is the binding the
// installed committee is built from, so the key files are not used here: a staged (not yet installed) key would name a node the committee
// does not list, and a wrong id cannot turn into a wrong "safe". Not reading it is reported (evaluateStop), never guessed.
func stopShardNode(ctx context.Context, f *validatorFlags, explicit string) (string, error) {
	if explicit != "" {
		return explicit, nil
	}
	v, err := f.load()
	if err != nil {
		return "", err
	}
	if v.cfg.ID == 0 {
		return "", fmt.Errorf("no identity id is configured (set \"id\" in the config or pass --id, and --shard-node)")
	}
	if v.cfg.RPC == "" {
		return "", fmt.Errorf("no RPC endpoint is configured to read the identity's shard node (set \"rpc\" in the config, or pass --shard-node)")
	}
	ch, err := v.dialWith(ctx, false, true)
	if err != nil {
		return "", err
	}
	defer ch.close()
	idn, err := ch.vr.Identity(ctx, v.cfg.ID)
	if err != nil {
		return "", fmt.Errorf("reading identity %d: %w", v.cfg.ID, err)
	}
	if idn.Current.EvmNodeID == "" {
		return "", fmt.Errorf("identity %d names no shard node", v.cfg.ID)
	}
	return idn.Current.EvmNodeID, nil
}

// stopEndpoints resolves the two endpoints from the flags, else the config's rootRpc and executionRpc.
func stopEndpoints(f *validatorFlags, root, execution string) (rootRPC, execRPC string, err error) {
	rootRPC, execRPC = strings.TrimRight(root, "/"), strings.TrimRight(execution, "/")
	if rootRPC != "" && execRPC != "" {
		return rootRPC, execRPC, nil
	}
	v, lerr := f.load()
	if lerr != nil {
		return "", "", fmt.Errorf("%w: --root-rpc and --execution are this validator's own endpoints (or set rootRpc and executionRpc in the config): %w",
			ErrValidator, lerr)
	}
	if rootRPC == "" {
		rootRPC = strings.TrimRight(v.cfg.RootRPC, "/")
	}
	if execRPC == "" {
		execRPC = strings.TrimRight(v.cfg.ExecutionRPC, "/")
	}
	if rootRPC == "" || execRPC == "" {
		return "", "", fmt.Errorf("%w: --root-rpc and --execution are this validator's own endpoints (or set rootRpc and executionRpc in the config)",
			ErrValidator)
	}
	return rootRPC, execRPC, nil
}

// stopReport is `validator exit --check-stop`: the answer, and an error while the nodes must keep running.
func stopReport(cmd *cobra.Command, f *validatorFlags, flags stopFlags, wait time.Duration) error {
	root, execution, err := stopEndpoints(f, flags.RootRPC, flags.ExecutionRPC)
	if err != nil {
		return err
	}
	node, nodeErr := stopShardNode(cmd.Context(), f, flags.ShardNode)
	v, err := runStopCheck(cmd.Context(), httpStopSources(root, execution), stopParticipant{ShardNodeID: node, ShardNodeErr: nodeErr}, wait,
		stopPollInterval, cmd.ErrOrStderr())
	if err != nil {
		return fmt.Errorf("%w: %w", ErrValidator, err)
	}
	return v.text(cmd.OutOrStdout())
}
