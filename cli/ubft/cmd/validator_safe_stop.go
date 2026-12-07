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
//  1. this validator is out of the installed committees. Both halves are derived here, not taken from an endpoint. The root's own leave check
//     (#1493) only names an epoch, and the trust base chain the validator installed confirms it: this root is in the committee of the epoch
//     before and not in that epoch's, every rung verified against the signatures of the committee before it from the operator's own trust
//     base file. The shard side is the shard configuration (PartitionDescriptionRecord) of the epoch the execution node's newest certificate
//     is of: the certificate commits that configuration's hash, so the root cannot serve another one, and the configuration has to list this
//     validator's shard node id with any of the earlier certified epochs' configurations as well, so a mistyped or foreign id is refused
//     rather than read as "not a member".
//  2. the successor epoch has made progress: a certificate of the epoch that dropped this root or a later one, verified with the derived
//     chain (the successor committee's first root QC), and a certified shard round under the configuration of item 1.
//  3. no duty of this validator is open. Its shard node's votes are owed while the certified shard configuration still lists it (item 1);
//     its handoff endorsement (#1493, ADR-0006) is owed only for a Prepare that has not become an epoch, so a certified successor epoch
//     means none is open; and a post-handoff endorsement under #1504's final signing falls to the committee that certified the round in
//     item 2, not to this one.
//
// The two node ids come from this validator's own key files: the committees list those ids, so neither an endpoint nor a flag can name another
// node and have "safe" follow. Nothing here is a consensus rule. Stake custody is untouched: claims stay with `validator claim`. Everything
// is a read; `exit --check-stop` sends no transaction.

const (
	// stopPollInterval is how long the wait sits between two checks. A check reads the leave endpoint, the execution node, the trust base
	// chain and one shard configuration, and its own requests are bounded.
	stopPollInterval = 10 * time.Second
	// stopAttemptTimeout bounds one check, so a wait cannot stall on one slow endpoint.
	stopAttemptTimeout = leaveCheckTimeout + 20*time.Second
	// evmPartition is the partition of the execution shard a validator serves (the one validateParentUC verifies too).
	evmPartition = types.PartitionID(8)
	// stopConfLookback bounds how many configurations before the certified one are read while looking for this validator's shard node.
	stopConfLookback = 8
)

// The reasons `--check-stop` says it is waiting for. They are stable: scripts and the report name them.
const (
	stopReasonRootCommittee   = "root-committee"      // this root is still in an installed root committee
	stopReasonShardCommittee  = "shard-committee"     // the certified shard configuration still lists this validator's shard node
	stopReasonSuccessorRootQC = "successor-root-qc"   // no verified certificate of the epoch that dropped this root or a later one
	stopReasonShardAck        = "successor-shard-ack" // no certified shard round under the successor configuration was found
	stopReasonShardNode       = "shard-node"          // this validator's shard node id cannot be tied to a certified configuration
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
	// ListedUntil is the last shard epoch whose configuration, as far as the check read back, still listed this validator's shard node.
	ListedUntil uint64 `json:"listedUntilShardEpoch"`
}

// stopVerdict is the operator's one answer: safe, with the facts behind it, or the reasons it is not.
type stopVerdict struct {
	Safe bool `json:"safeToStop"`
	// LeftAfterEpoch is the first root epoch the validator is not part of (0 when it is still a member).
	LeftAfterEpoch uint64 `json:"leftAfterRootEpoch"`
	// RootNode is the root node id the answer is about: this validator's own, read from its keys.
	RootNode string `json:"rootNode,omitempty"`
	// RootQC and ShardAck are set once the successor epoch has made the progress they name.
	RootQC   *stopRootQC   `json:"successorRootQC,omitempty"`
	ShardAck *stopShardAck `json:"successorShardAck,omitempty"`
	// ShardNode is the node id the shard-committee check used, so the answer can be audited.
	ShardNode  string        `json:"shardNode,omitempty"`
	WaitingFor []stopWaiting `json:"waitingFor,omitempty"`
}

// stopParticipant names this validator in the two committees. Both ids are read from the validator's own key files, which is what the installed
// committees list: an unreadable id is reported, never guessed, and `--shard-node` can only confirm the derived one.
type stopParticipant struct {
	RootNodeID  string
	ShardNodeID string
	// RootErr and ShardErr are why an id is unknown; they are reported with the reason, never swallowed.
	RootErr  error
	ShardErr error
}

// listsShardNode reports whether a shard configuration lists one node id.
func listsShardNode(conf *types.PartitionDescriptionRecord, nodeID string) bool {
	if conf == nil || nodeID == "" {
		return false
	}
	for _, validator := range conf.Validators {
		if validator != nil && validator.NodeID == nodeID {
			return true
		}
	}
	return false
}

// stopEvidence is what the reads of one check produced, errors included, so that every "not yet" keeps its reason.
type stopEvidence struct {
	Left    leaveResponse
	LeftErr error
	// LeftAfter is the first root epoch the verified trust base chain does not list this root in: the departure the leave check names, confirmed
	// against the chain the validator installed. LeftAfterErr says why it could not be confirmed (errNotLeft when the chain still lists it).
	LeftAfter    uint64
	LeftAfterErr error

	UC    *signedUCView
	UCErr error

	Conf     *types.PartitionDescriptionRecord
	ConfHash []byte
	ConfErr  error

	// Earlier are the configurations of the epochs before the certified one, newest first, that were read while looking for this validator's
	// shard node: a configuration that lists it, at any epoch, is what makes "it is not listed now" mean "it left" rather than "this id is wrong".
	Earlier []*types.PartitionDescriptionRecord
	// EarlierErr says why no earlier configuration could be read at all.
	EarlierErr error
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
	v.RootNode = ev.Left.NodeID
	if ev.Left.Epoch == 0 {
		waiting(stopReasonRootCommittee, "this root is still in the installed root committee (the leave check named no epoch without it)")
		return v
	}
	// (1) the root committee, derived: the chain the validator installed is asked to confirm the departure from both sides.
	if ev.LeftAfterErr != nil {
		if errors.Is(ev.LeftAfterErr, errNotLeft) {
			waiting(stopReasonRootCommittee, "%v", ev.LeftAfterErr)
		} else {
			waiting(stopReasonRead, "the departure could not be confirmed from the installed trust base chain: %v", ev.LeftAfterErr)
		}
		return v
	}
	v.LeftAfterEpoch = ev.LeftAfter
	if ev.LeftAfter == 0 {
		waiting(stopReasonRootCommittee, "this root is still in the installed root committee (no verified trust base drops it)")
		return v
	}
	// (2) the successor epoch's first root QC: a certificate of that epoch, verified with the chain this validator derived.
	switch {
	case ev.UCErr != nil:
		waiting(stopReasonRead, "the execution node's verified certificate could not be read: %v", ev.UCErr)
		return v
	case ev.UC == nil || ev.UC.RootEpoch < ev.LeftAfter:
		waiting(stopReasonSuccessorRootQC, "a certified root round of root epoch %d or later (the successor committee's first QC)", ev.LeftAfter)
		return v
	}
	v.RootQC = &stopRootQC{Epoch: ev.UC.RootEpoch, Round: ev.UC.RootRound}
	// (1) the shard committee and (2) the shard's acknowledgement of it: a certified shard round under a configuration the certificate
	// commits, that does not list this validator's shard node but is preceded by one that does.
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
		if p.ShardErr != nil {
			waiting(stopReasonShardNode, "this validator's own shard node id could not be read, so the certified shard configuration cannot be checked for it: %v", p.ShardErr)
		} else {
			waiting(stopReasonShardNode, "this validator's shard node id is unknown, so the certified shard configuration cannot be checked for it")
		}
		return v
	case listsShardNode(ev.Conf, p.ShardNodeID):
		waiting(stopReasonShardCommittee, "the certified shard configuration of epoch %d still lists this validator's shard node %s, so it owes its votes",
			ev.Conf.Epoch, p.ShardNodeID)
		return v
	}
	// The id is not in the certified configuration. That is only "it left" if an earlier configuration listed the same id; otherwise the id may
	// be a typo, another node's, or of a form the configuration does not use, and none of those may be answered with "safe".
	listedUntil := uint64(0)
	for _, conf := range ev.Earlier {
		if listsShardNode(conf, p.ShardNodeID) {
			listedUntil = conf.Epoch
			break
		}
	}
	switch {
	case listedUntil == 0 && ev.EarlierErr != nil:
		waiting(stopReasonRead, "the configurations before the certified one of epoch %d could not be read, so this validator's shard node id cannot be tied to the committee: %v",
			ev.UC.ShardEpoch, ev.EarlierErr)
		return v
	case listedUntil == 0:
		waiting(stopReasonShardNode, "the shard node id %s is in no shard configuration this check read (epochs %d and before), so it cannot be told from a wrong id: "+
			"check the id against the committee's own list", p.ShardNodeID, ev.UC.ShardEpoch)
		return v
	}
	v.ShardAck = &stopShardAck{Epoch: ev.UC.ShardEpoch, Round: ev.UC.ShardRound, Conf: fmt.Sprintf("%x", ev.ConfHash), ListedUntil: listedUntil}
	v.Safe = len(v.WaitingFor) == 0
	return v
}

// stopSources are the reads of one check, injectable so the wait can be tested without endpoints.
type stopSources struct {
	leave     func(context.Context) (leaveResponse, error)
	departure func(context.Context, uint64) (uint64, error)
	successor func(context.Context) (*signedUCView, error)
	shardConf func(context.Context, uint64) (*types.PartitionDescriptionRecord, []byte, error)
}

// checkStopOnce runs one check.
func checkStopOnce(ctx context.Context, src stopSources, p stopParticipant) stopVerdict {
	var ev stopEvidence
	ev.Left, ev.LeftErr = src.leave(ctx)
	if ev.LeftErr == nil && ev.Left.Epoch != 0 {
		ev.LeftAfter, ev.LeftAfterErr = src.departure(ctx, ev.Left.Epoch)
		if ev.LeftAfterErr == nil && ev.LeftAfter != 0 {
			ev.UC, ev.UCErr = src.successor(ctx)
			if ev.UCErr == nil && ev.UC != nil && ev.UC.RootEpoch >= ev.LeftAfter {
				ev.Conf, ev.ConfHash, ev.ConfErr = src.shardConf(ctx, ev.UC.ShardEpoch)
				if ev.ConfErr == nil && ev.Conf != nil && p.ShardNodeID != "" && !listsShardNode(ev.Conf, p.ShardNodeID) {
					ev.Earlier, ev.EarlierErr = confsBefore(ctx, src, p.ShardNodeID, ev.UC.ShardEpoch)
				}
			}
		}
	}
	return evaluateStop(p, ev)
}

// confsBefore reads the shard configurations before the certified one, newest first, until one lists the shard node: the guard that the id has
// once been a member's id. It stops at the first listing and is bounded in the epochs it reads.
func confsBefore(ctx context.Context, src stopSources, nodeID string, epoch uint64) ([]*types.PartitionDescriptionRecord, error) {
	var read []*types.PartitionDescriptionRecord
	var errs []error
	for i := uint64(1); i <= stopConfLookback && epoch > i; i++ {
		if err := ctx.Err(); err != nil {
			return read, err
		}
		conf, _, err := src.shardConf(ctx, epoch-i)
		if err != nil {
			errs = append(errs, fmt.Errorf("epoch %d: %w", epoch-i, err))
			continue
		}
		if conf == nil {
			continue
		}
		read = append(read, conf)
		if listsShardNode(conf, nodeID) {
			return read, nil
		}
	}
	if len(read) == 0 {
		return nil, errors.Join(errs...)
	}
	return read, nil
}

// runStopCheck asks until the answer is safe, then once more never: wait bounds the whole wait (0 asks once) and interval the pause.
func runStopCheck(ctx context.Context, src stopSources, p stopParticipant, wait, interval time.Duration, progress io.Writer) (stopVerdict, error) {
	if interval <= 0 {
		interval = stopPollInterval
	}
	var deadline time.Time
	if wait > 0 {
		deadline = time.Now().Add(wait)
	}
	for {
		attemptCtx, cancel := stopAttempt(ctx, deadline)
		v := checkStopOnce(attemptCtx, src, p)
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

// stopAttempt bounds one check by the check's own timeout and by the wait's deadline, whichever comes first: --wait 10s ends in about ten
// seconds, and never one whole attempt later.
func stopAttempt(ctx context.Context, deadline time.Time) (context.Context, context.CancelFunc) {
	if deadline.IsZero() {
		return context.WithTimeout(ctx, stopAttemptTimeout)
	}
	return context.WithTimeout(ctx, min(stopAttemptTimeout, time.Until(deadline)))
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
	_, err := fmt.Fprintf(w, "the nodes of root %s can be stopped: the installed trust base chain drops it after root epoch %d, root round %d of epoch %d is certified, "+
		"and the shard certified round %d under the configuration of epoch %d (hash %s) no longer lists shard node %s, which the configuration of epoch %d still did; "+
		"no duty of this validator is open.\n",
		v.RootNode, v.LeftAfterEpoch, v.RootQC.Round, v.RootQC.Epoch, v.ShardAck.Round, v.ShardAck.Epoch, v.ShardAck.Conf, v.ShardNode, v.ShardAck.ListedUntil)
	return err
}

// httpStopSources are the reads of a live check on the validator's own root and execution endpoints. The trust base chain and the departing
// answer are verified with `trust`, so a substituted endpoint cannot turn any of these reads into "safe".
func httpStopSources(root, execution string, trust *stopTrust, p stopParticipant) stopSources {
	root = strings.TrimRight(root, "/")
	exec := ethExecution{url: execution, client: &http.Client{Timeout: 3 * time.Second}}
	return stopSources{
		leave: func(ctx context.Context) (leaveResponse, error) {
			var left leaveResponse
			err := handoffPost(ctx, &http.Client{Timeout: leaveCheckTimeout + 5*time.Second}, root+leavePath, []byte("{}"), &left)
			return left, err
		},
		departure: func(ctx context.Context, hint uint64) (uint64, error) {
			return stopDeparture(ctx, trust, p.RootNodeID, hint)
		},
		successor: func(ctx context.Context) (*signedUCView, error) {
			return findLastSignedUC(ctx, exec, root, "", 0, trust.Get)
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

// stopFlags are where `validator exit --check-stop` and `validator status --stop-check` look for their endpoints and the installed trust base.
type stopFlags struct {
	RootRPC      string
	ExecutionRPC string
	// TrustBase is the trust base file this validator was installed with (chain-verified from it): the check refuses to answer "safe" without it.
	TrustBase string
	ShardNode string
}

// stopParticipantOf reads this validator's two node ids from its own keys, and accepts `--shard-node` only when it confirms the derived shard id.
// The installed committees list the ids the key files name, so a flag, a staged key or an endpoint naming another node cannot produce "safe": a
// disagreement is a refusal (reason shard-node), not a different answer.
func stopParticipantOf(f *validatorFlags, explicitShardNode string) stopParticipant {
	var p stopParticipant
	v, err := f.load()
	if err != nil {
		p.RootErr, p.ShardErr = err, err
		return p
	}
	if root, err := readKeyConf(v.abs(v.cfg.RootKeys)); err != nil {
		p.RootErr = fmt.Errorf("the root node keys: %w", err)
	} else if id, err := root.NodeID(); err != nil {
		p.RootErr = fmt.Errorf("the root node key: %w", err)
	} else {
		p.RootNodeID = id.String()
	}
	var shard string
	var shardErr error
	switch {
	case v.cfg.EVMAuthority != nil:
		a := evmAuthorityConfig{Socket: v.abs(v.cfg.EVMAuthority.Socket), Credential: v.abs(v.cfg.EVMAuthority.Credential),
			NodeInfo: v.abs(v.cfg.EVMAuthority.NodeInfo)}
		authority, err := loadEVMAuthority(a)
		if err != nil {
			shardErr = fmt.Errorf("the signing authority's node info: %w", err)
			break
		}
		shard = authority.Node()
	default:
		evm, err := readKeyConf(v.abs(v.cfg.EVMKeys))
		if err != nil {
			shardErr = fmt.Errorf("the EVM shard node keys: %w", err)
			break
		}
		id, err := evm.NodeID()
		if err != nil {
			shardErr = fmt.Errorf("the EVM shard node key: %w", err)
			break
		}
		shard = id.String()
	}
	if shardErr == nil && explicitShardNode != "" && explicitShardNode != shard {
		shardErr = fmt.Errorf("--shard-node names %s, but this validator's own EVM key names %s", explicitShardNode, shard)
		shard = ""
	}
	p.ShardNodeID, p.ShardErr = shard, shardErr
	return p
}

// stopEndpoints resolves the two endpoints and the installed trust base file from the flags, else the config.
func stopEndpoints(f *validatorFlags, flags stopFlags) (rootRPC, execRPC string, trust *types.RootTrustBaseV1, err error) {
	rootRPC, execRPC = strings.TrimRight(flags.RootRPC, "/"), strings.TrimRight(flags.ExecutionRPC, "/")
	trustFile := flags.TrustBase
	if rootRPC != "" && execRPC != "" && trustFile != "" {
		if trust, err = readTrustBase(trustFile); err != nil {
			return "", "", nil, fmt.Errorf("%w: %w", ErrValidator, err)
		}
		return rootRPC, execRPC, trust, nil
	}
	v, lerr := f.load()
	if lerr != nil {
		return "", "", nil, fmt.Errorf("%w: --root-rpc, --execution and --trust-base are this validator's own (or set rootRpc, executionRpc and trustBase in the config): %w",
			ErrValidator, lerr)
	}
	if rootRPC == "" {
		rootRPC = strings.TrimRight(v.cfg.RootRPC, "/")
	}
	if execRPC == "" {
		execRPC = strings.TrimRight(v.cfg.ExecutionRPC, "/")
	}
	if trustFile == "" {
		trustFile = v.cfg.TrustBase
		if trustFile != "" {
			trustFile = v.abs(trustFile)
		}
	}
	if rootRPC == "" || execRPC == "" {
		return "", "", nil, fmt.Errorf("%w: --root-rpc and --execution are this validator's own endpoints (or set rootRpc and executionRpc in the config)",
			ErrValidator)
	}
	if trustFile == "" {
		return "", "", nil, fmt.Errorf("%w: --trust-base is the trust base file this validator was installed with: without it the certificate and the "+
			"departure cannot be verified from a locally held chain (or set trustBase in the config)", ErrValidator)
	}
	if trust, err = readTrustBase(trustFile); err != nil {
		return "", "", nil, fmt.Errorf("%w: %w", ErrValidator, err)
	}
	return rootRPC, execRPC, trust, nil
}

// stopReport is `validator exit --check-stop`: the answer, and an error while the nodes must keep running.
func stopReport(cmd *cobra.Command, f *validatorFlags, flags stopFlags, wait time.Duration) error {
	root, execution, pin, err := stopEndpoints(f, flags)
	if err != nil {
		return err
	}
	p := stopParticipantOf(f, flags.ShardNode)
	src := httpStopSources(root, execution, stopTrustFrom(pin, root), p)
	v, err := runStopCheck(cmd.Context(), src, p, wait, stopPollInterval, cmd.ErrOrStderr())
	if err != nil {
		return fmt.Errorf("%w: %w", ErrValidator, err)
	}
	return v.text(cmd.OutOrStdout())
}
