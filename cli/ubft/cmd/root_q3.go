package cmd

import (
	"context"
	"crypto"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/unicitynetwork/bft-core/core/epoch/delivery"
	"github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/core/epoch/runtime"
	"github.com/unicitynetwork/bft-core/core/handoff"
	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	"github.com/unicitynetwork/bft-core/core/handoff/delivery"
	"github.com/unicitynetwork/bft-core/core/keyvaluedb"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus"
	"github.com/unicitynetwork/bft-core/core/rootchain/partitions"
	"github.com/unicitynetwork/bft-go-base/types"
	"github.com/unicitynetwork/bft-go-base/types/hex"
)

// The Q3 acceptance lane's root node: a verified Q3 history, the install journal and the V3 handoff pipeline, enabled by --q3-lane and by
// nothing else. A node started without it constructs no runtime and behaves exactly as before.
const q3JournalDBFileName = "q3-journal.db"

// newRootQ3Runtime opens the install journal and rebuilds the verified history from the pinned genesis trust base and every staged bundle.
func newRootQ3Runtime(journal keyvaluedb.KeyValueDB, genesis *types.RootTrustBaseV1, protocol q3format.ProtocolConfig) (*q3active.Runtime, error) {
	rt, err := q3active.New(q3active.Config{DB: journal, Genesis: genesis, Protocol: protocol})
	if err != nil {
		return nil, fmt.Errorf("q3 runtime: %w", err)
	}
	return rt, nil
}

// attachRootQ3 wires the runtime's participants: the manager is the root installer and the safety module the signing gate. A root process
// hosts no shard node and no signing authority, so those two participants are the runtime's own guarded lookups, which are bound to it by
// construction. Recover completes any unfinished installation and checks every finished one before anything is admitted.
func attachRootQ3(ctx context.Context, rt *q3active.Runtime, cm *consensus.ConsensusManager, journal string) error {
	if err := rt.Attach(q3active.Participants{Root: cm, Safety: cm.SafetyModule(), Shard: rt.Trust(nil), Authority: rt.Trust(nil)}); err != nil {
		return fmt.Errorf("q3 runtime: %w", err)
	}
	if err := rt.Recover(ctx); err != nil {
		return fmt.Errorf("q3 runtime recovery: %w", storedPackageAdvice(err, journal))
	}
	return nil
}

// storedPackageAdvice adds to the refusal of a stored activation package the file it is in and where the handbook says what to do: that depends on the
// role and on where the node's signing key is. Every other error stays as it is.
func storedPackageAdvice(err error, journal string) error {
	if !errors.Is(err, q3active.ErrStoredRefused) {
		return err
	}
	return fmt.Errorf("%w. The package is in %s and the node does not start with it. Keep the data directory and see \"Refused activation package\" in docs/operations/validator-handbook.md", err, journal)
}

// q3BundleProvider serves the activation bundle of a successor epoch from this node's own committed old tip, or as the journal staged it.
type q3BundleProvider struct {
	cm q3EvidenceHolder
	rt *q3active.Runtime
}

// q3EvidenceHolder is what the provider asks of the consensus manager: this node's own evidence of the activation into an epoch.
type q3EvidenceHolder interface {
	Q3ActivationEvidence(epoch uint64) (q3format.Link, *abdrc.CommittedBlock, []byte, error)
}

func (p q3BundleProvider) Q3Bundle(ctx context.Context, epoch uint64) (q3active.Bundle, error) {
	// an activation this node has already staged is served from the journal: once the roots have moved on, the committed tree no longer
	// holds the old tip its live evidence needs. It is one indexed, cancellation-aware read, so a request for a historical or absent epoch
	// costs the same whatever the journal holds.
	if b, ok, err := p.rt.StagedBundleAt(ctx, epoch); err != nil || ok {
		return b, err
	}
	link, head, candidate, err := p.cm.Q3ActivationEvidence(epoch)
	if err != nil {
		return q3active.Bundle{}, err
	}
	return p.rt.BundleFor(link, head, candidate)
}

// installQ3Epochs activates every successor epoch up to the target, each from this node's own committed evidence when it holds it and
// otherwise from a root peer, and always through the runtime's journal: nothing a peer serves is trusted before the runtime has verified
// it against the history and every participant has installed it.
//
// A root that does not hold the committed checkpoint itself waits for a peer that does (#1080): see awaitFromRootPeers.
//
// A voter of an epoch that endorses final handoffs (#1493) does not wait here: every old member that waits is a vote less for the endorsement, or for the
// certificate that makes the handoff final, and all of them may have been restarted with the same target. It asks its peers once, and with the in-process
// switch it then starts in the installed epoch, installs when it has the package itself or a peer serves it, and goes on to the target. A root that does not
// vote in the installed epoch waits, and so does one whose own stored evidence is damaged.
func installQ3Epochs(ctx context.Context, log *slog.Logger, host handoffdelivery.Host, peers []peer.AddrInfo, rt *q3active.Runtime, cm *consensus.ConsensusManager, target uint64, retry installRetry, inProcessSwitch bool) error {
	provider := q3BundleProvider{cm: cm, rt: rt}
	for epoch := cm.InstalledRootEpoch() + 1; epoch <= target; epoch++ {
		bundle, wait, err := q3InstallBundle(ctx, log, epoch, provider.Q3Bundle, retry, cm.EndorsesNextEpoch(), inProcessSwitch, func(ctx context.Context, retry installRetry) (q3active.Bundle, error) {
			// each answer is authenticated against this root's history and install checks before it is chosen (Authenticate stages
			// nothing), so one peer serving an invalid bundle cannot mask a later honest one; Activate then re-verifies the chosen one
			return awaitFromRootPeers(ctx, retry, peers, func(ctx context.Context, id peer.ID) (q3active.Bundle, error) {
				return q3delivery.Request(ctx, host, id, epoch)
			}, rt.Authenticate, installWaitLogger(log, "activation", epoch))
		})
		if err != nil {
			return err
		}
		if wait {
			cm.AwaitEpoch(target)
			return nil
		}
		if err := rt.Activate(ctx, bundle); err != nil {
			return fmt.Errorf("install activation of epoch %d: %w", epoch, err)
		}
	}
	return nil
}

// neededVoterFetch bounds the one time a voter of the installed epoch asks its peers before it starts, so that slow peers do not keep its votes back.
const neededVoterFetch = 10 * time.Second

// q3InstallBundle is the bundle a start installs epoch from: this root's own, else a peer's. wait is true when there is none yet and this root is a voter of
// the installed epoch that the next one may need (ConsensusManager.EndorsesNextEpoch): it then starts in the installed epoch and the in-process switch installs
// the next one. Any other root asks its peers for as long as it was told to. Without the in-process switch, only a voter that lacks nothing but the endorsement
// does not wait: it must run in the old epoch.
func q3InstallBundle(ctx context.Context, log *slog.Logger, epoch uint64, own func(context.Context, uint64) (q3active.Bundle, error), retry installRetry, voter, inProcessSwitch bool,
	fromPeers func(context.Context, installRetry) (q3active.Bundle, error)) (bundle q3active.Bundle, wait bool, err error) {
	bundle, err = own(ctx, epoch)
	if err == nil {
		return bundle, false, nil
	}
	needed := voter && (errors.Is(err, handoff.ErrNotEndorsed) || inProcessSwitch && errors.Is(err, consensus.ErrQ3EvidenceAbsent))
	fetch := ctx
	if needed {
		var done context.CancelFunc
		fetch, done = context.WithTimeout(ctx, neededVoterFetch)
		defer done()
		retry.wait = 0
	}
	bundle, fetchErr := fromPeers(fetch, retry)
	switch {
	case fetchErr == nil:
		return bundle, false, nil
	case needed && inProcessSwitch && ctx.Err() == nil:
		log.Warn("no complete activation is available yet: starting in the installed epoch, which needs this root's votes; the switch follows in process", "target", epoch, "error", errors.Join(err, fetchErr))
		return q3active.Bundle{}, true, nil
	case needed:
		fetchErr = errors.Join(fetchErr, fmt.Errorf("this root must run in the old epoch until the endorsement exists (start it without --install-handoff-epoch): %w", err))
	}
	return q3active.Bundle{}, false, fmt.Errorf("no root peer served verified activation of epoch %d: %w", epoch, errors.Join(fetchErr, errNoQ3Bundle))
}

var errNoQ3Bundle = errors.New("activation bundle unavailable")

// installWaitLogger reports an install that waits for a root peer: the first refusal, then about every tenth, so a long wait is visible
// without a line per attempt.
func installWaitLogger(log *slog.Logger, what string, epoch uint64) func(int, error) {
	if log == nil {
		return nil
	}
	return func(attempt int, err error) {
		if attempt == 1 || attempt%10 == 0 {
			log.Info("no root peer serves the "+what+" of the epoch yet: asking again (#1080)", "epoch", epoch, "attempt", attempt, "error", err)
		}
	}
}

// rootHandoffQ3Planner is the V3 plan of the operator endpoint, implemented by a manager wired to a verified Q3 history.
type rootHandoffQ3Planner interface {
	PlanHandoffV3(*types.RootTrustBaseV1, *assignment.Proposal, []byte) (abdrc.HandoffApprovalMsg, error)
}

// rootQ3CandidateResponse is a V3 candidate for the operator to collect readiness receipts over.
type rootQ3CandidateResponse struct {
	Body              hex.Bytes `json:"body"`
	Candidate         hex.Bytes `json:"candidate"`
	CandidatePreimage hex.Bytes `json:"candidatePreimage,omitempty"`
	Attempt           uint64    `json:"attempt"`
	ActivationRound   uint64    `json:"activationRound"`
}

// rootQ3CandidateHandler returns the candidate PlanV3Candidate derives from this validator's committed state. It registers nothing.
func rootQ3CandidateHandler(operator interface {
	PlanV3Candidate(*types.RootTrustBaseV1, *assignment.Proposal) (consensus.V3Candidate, error)
}) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !localOperatorRequest(w, r) {
			return
		}
		var request rootHandoffPlanRequest
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&request) != nil {
			http.Error(w, "invalid candidate request", http.StatusBadRequest)
			return
		}
		c, err := operator.PlanV3Candidate(request.NextTrustBase, request.EVMAssignment)
		if err != nil {
			http.Error(w, err.Error(), http.StatusUnprocessableEntity)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(rootQ3CandidateResponse{Body: c.Body.Encode(), Candidate: c.Candidate[:], CandidatePreimage: c.CandidatePreimage,
			Attempt: c.Attempt, ActivationRound: c.ActivationRound})
	}
}

// rootQ3StageRequest hands a root the candidate another validator derived.
type rootQ3StageRequest struct {
	Body      hex.Bytes `json:"body"`
	Candidate hex.Bytes `json:"candidate"`
	Attempt   uint64    `json:"attempt"`
	Preimage  hex.Bytes `json:"preimage,omitempty"` // the coupled candidate's canonical preimage; empty for a root-only change
}

// rootQ3StageHandler stages a candidate on this validator.
func rootQ3StageHandler(operator interface {
	StageV3Candidate(body []byte, candidate [32]byte, attempt uint64, preimage []byte) error
}) http.HandlerFunc {
	return q3Endpoint(func(_ context.Context, raw json.RawMessage) (any, error) {
		var req rootQ3StageRequest
		if err := json.Unmarshal(raw, &req); err != nil {
			return nil, err
		}
		if len(req.Candidate) != 32 {
			return nil, errors.New("the candidate digest is not 32 bytes")
		}
		var digest [32]byte
		copy(digest[:], req.Candidate)
		if err := operator.StageV3Candidate(req.Body, digest, req.Attempt, req.Preimage); err != nil {
			return nil, err
		}
		return struct{}{}, nil
	})
}

// selectRootQ3RequestHistory selects the view-aware request branch from this root's verified history: a shard's requests are counted
// under the request view of the assignment the history activated for it (weighted for a coupled V3 assignment), never under the committed
// ShardInfo that may lag behind an activation. The anchor of a shard is its genesis configuration, the committed candidates are the
// manager's retained ones.
//
// Only a root whose verified history holds an activation selects it. Until then every shard is unit-weighted and the committed ShardInfo
// is the right (and only) context; the view-aware branch needs a certified parent state, which a shard does not have before its first
// certificate, so selecting it at genesis would refuse the very first blocks.
//
// The same history judges the request authority of a successor at H from the start, the first H included (SetSuccessorRequestHistory).
func selectRootQ3RequestHistory(rt *q3active.Runtime, cm *consensus.ConsensusManager, orchestration *partitions.Orchestration, network uint64) error {
	h, err := rt.RequestHistory(q3active.RequestHistoryConfig{Candidates: cm,
		Anchor: func(p types.PartitionID, s types.ShardID) (*types.PartitionDescriptionRecord, error) {
			return orchestration.ShardConfigByEpoch(p, s, 0)
		}, HashAlg: crypto.SHA256, Network: network, Version: q3RequestProtocolVersion})
	if err != nil {
		return fmt.Errorf("q3 request history: %w", err)
	}
	cm.SetSuccessorRequestHistory(h)
	if !rootQ3HasActivation(rt) {
		return nil
	}
	return cm.SelectRequestHistory(h)
}

// rootQ3HasActivation reports whether the verified history holds an activated epoch beyond the genesis one.
func rootQ3HasActivation(rt *q3active.Runtime) bool {
	_, ok := rt.Activated(2)
	return ok
}

// q3RequestProtocolVersion is the certified request protocol version the request contexts are labelled with.
const q3RequestProtocolVersion = 1
