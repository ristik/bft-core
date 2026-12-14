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
//     is of: the certificate commits that configuration's hash, so the root cannot serve another one, and the configuration's validators are
//     compared with the id this validator joined with - its VR registration, read from the deployment's own records (#1550) - so a mistyped or
//     foreign id is refused rather than read as "not a member".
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
	// Join is the VR identity whose join record bound the shard node id, and Binding which of its two bindings the decision used: "installed", or
	// "staged" (the key the shard node runs with after the next boundary). The record is this validator's own registration, so an auditor can read
	// back why the id is this validator's.
	Join    uint64 `json:"joinIdentity"`
	Binding string `json:"joinBinding"`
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

	// Join is this validator's own join record (its VR registration) and JoinErr why it could not be read: it is what makes "the certified
	// configuration does not list this id" mean "it left" rather than "this id is not this validator's".
	Join    *stopJoin
	JoinErr error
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
	// The answer is about this validator's own root, and the leave check has to be about the same node: printing the endpoint's id, or comparing
	// epochs across two different roots, would let a substituted answer describe another node than the one the decision used (#1550).
	v.RootNode = p.RootNodeID
	if p.RootNodeID == "" {
		// reported as itself: with no id of its own the answer cannot be about this validator, and saying the leave check named another root would
		// blame the endpoint for a local read
		if p.RootErr != nil {
			waiting(stopReasonRead, "this validator's own root node id could not be read, so the answer cannot be about this validator: %v", p.RootErr)
		} else {
			waiting(stopReasonRead, "this validator's own root node id is unknown, so the answer cannot be about this validator")
		}
		return v
	}
	if ev.Left.NodeID != p.RootNodeID {
		waiting(stopReasonRead, "the root's leave check answered for root %q, but this validator's own root key names %q: the answer is not about this validator",
			ev.Left.NodeID, p.RootNodeID)
		return v
	}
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
	// The id is not in the certified configuration. That is only "it left" if the id is this validator's own: its join record (the VR registration
	// it enrolled with) has to bind exactly this EVM node id, and this root. Otherwise the id may be a typo, another node's, or a key file the
	// validator never joined with, and none of those may be answered with "safe".
	//
	// The record can bind two ids, and the configuration is checked for both: a validator whose key file already holds the staged binding is still a
	// member while the certified configuration lists the installed one, because the committee owes its votes to the id it lists, not to the id the
	// local key names (#1550 review).
	bound, boundForm := ev.Join.stillListed(ev.Conf)
	switch {
	case ev.JoinErr != nil:
		waiting(stopReasonRead, "this validator's own join record (its VR registration) could not be read, so its shard node id %s cannot be tied to it: %v",
			p.ShardNodeID, ev.JoinErr)
		return v
	case ev.Join == nil:
		waiting(stopReasonShardNode, "this validator's own join record was not read, so the shard node id %s cannot be told from a wrong one", p.ShardNodeID)
		return v
	case ev.Join.RootNodeID != p.RootNodeID:
		waiting(stopReasonShardNode, "the join record of this validator (VR identity %d) names root node %s, but this validator's own root key names %s: "+
			"the keys are not the ones it joined with", ev.Join.ID, ev.Join.RootNodeID, p.RootNodeID)
		return v
	case !ev.Join.namesShardNode(p.ShardNodeID):
		waiting(stopReasonShardNode, "the join record of this validator (VR identity %d) names the EVM node %s%s, not %s: the id is not this validator's own, "+
			"so the certified configuration cannot be read as not listing it", ev.Join.ID, ev.Join.EVMNodeID, stagedNote(ev.Join.Staged), p.ShardNodeID)
		return v
	case bound != "":
		waiting(stopReasonShardCommittee, "the certified shard configuration of epoch %d still lists this validator's %s EVM node %s%s, so it still owes its votes",
			ev.Conf.Epoch, boundForm, bound, bindingNote(boundForm))
		return v
	}
	v.ShardAck = &stopShardAck{Epoch: ev.UC.ShardEpoch, Round: ev.UC.ShardRound, Conf: fmt.Sprintf("%x", ev.ConfHash), Join: ev.Join.ID}
	if p.ShardNodeID == ev.Join.Staged {
		v.ShardAck.Binding = stopBindingStaged
	} else {
		v.ShardAck.Binding = stopBindingInstalled
	}
	v.Safe = len(v.WaitingFor) == 0
	return v
}

// stopSources are the reads of one check, injectable so the wait can be tested without endpoints.
type stopSources struct {
	leave     func(context.Context) (leaveResponse, error)
	departure func(context.Context, uint64) (uint64, error)
	successor func(context.Context) (*signedUCView, error)
	shardConf func(context.Context, uint64) (*types.PartitionDescriptionRecord, []byte, error)
	join      func(context.Context) (stopJoin, error)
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
					if src.join == nil {
						ev.JoinErr = errors.New("no join record was read")
					} else if j, err := src.join(ctx); err != nil {
						ev.JoinErr = err
					} else {
						ev.Join = &j
					}
				}
			}
		}
	}
	return evaluateStop(p, ev)
}

// stagedNote renders a staged binding for a reason, so the operator sees both ids the record holds.
func stagedNote(staged string) string {
	if staged == "" {
		return ""
	}
	return fmt.Sprintf(" (staged %s)", staged)
}

// bindingText is the answer's words for the binding the decision used: a staged key is this validator's own, but it is not the one the committee that
// dropped it listed.
func (a *stopShardAck) bindingText() string {
	if a.Binding == stopBindingStaged {
		return "its staged EVM node, the binding installed at the next boundary"
	}
	return "its EVM node"
}

// bindingNote says what a listed binding means, so "still lists the installed EVM node" is not read as the validator's current key being a member
// by accident.
func bindingNote(form string) string {
	if form == stopBindingStaged {
		return " (the binding installed at the next boundary)"
	}
	return ""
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
		"and the shard certified round %d under the configuration of epoch %d (hash %s) no longer lists shard node %s, which this validator's own join record "+
		"(VR identity %d) names as %s; no duty of this validator is open.\n",
		v.RootNode, v.LeftAfterEpoch, v.RootQC.Round, v.RootQC.Epoch, v.ShardAck.Round, v.ShardAck.Epoch, v.ShardAck.Conf, v.ShardNode,
		v.ShardAck.Join, v.ShardAck.bindingText())
	return err
}

// httpStopSources are the reads of a live check on the validator's own root and execution endpoints. The trust base chain and the departing
// answer are verified with `trust`, so a substituted endpoint cannot turn any of these reads into "safe".
func httpStopSources(root, execution string, trust *stopTrust, p stopParticipant, join func(context.Context) (stopJoin, error)) stopSources {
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
			return findLastSignedUC(ctx, exec, root, "", 0, trust.ForSeal)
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
		join: join,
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
	src := httpStopSources(root, execution, stopTrustFrom(pin, root), p, func(ctx context.Context) (stopJoin, error) { return stopJoinRecord(ctx, f) })
	v, err := runStopCheck(cmd.Context(), src, p, wait, stopPollInterval, cmd.ErrOrStderr())
	if err != nil {
		return fmt.Errorf("%w: %w", ErrValidator, err)
	}
	return v.text(cmd.OutOrStdout())
}
