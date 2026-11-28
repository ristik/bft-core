package consensus

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"

	"github.com/unicitynetwork/bft-core/evmroot"
	"github.com/unicitynetwork/bft-core/rootchain/consensus/storage"
	drctypes "github.com/unicitynetwork/bft-core/rootchain/consensus/types"
)

// evidenceHolder is the part of the block store that holds a handoff's evidence (bft-core#1381): the successor body and the bound candidate.
type evidenceHolder interface {
	HandoffEvidenceNeed(c *evmroot.ControlState) (storage.EvidenceNeed, error)
	RetainStagedEvidence(e storage.StagedEvidence) error
}

// fetchHandoffEvidence fetches what need lacks from the other roots, content-addressed by the authenticated body id and candidate digest, and
// checks it against need; nothing is retained. A root that never executed the Freeze (it recovered from a committed head past it) holds the
// authenticated control but neither the body (the committing vote, its certificate and the finalized trust-base entry derive from it) nor the
// candidate (the executor refuses H without it rather than executing it as root-only). One deadline bounds the step, as for the witnesses.
// What could be had is returned with the error for what could not.
func (x *ConsensusManager) fetchHandoffEvidence(ctx context.Context, need storage.EvidenceNeed, peers func() []peer.ID) (storage.StagedEvidence, error) {
	if !need.Missing() {
		return storage.StagedEvidence{}, nil
	}
	if x.witnesses == nil {
		return storage.StagedEvidence{}, fmt.Errorf("%w: no fetcher", storage.ErrAssignmentEvidence)
	}
	budget := 5 * time.Second
	if x.params != nil && x.params.LocalTimeout > 0 {
		budget = x.params.LocalTimeout / 2
	}
	ctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	ps := peers()
	var body, candidate []byte
	var errs []error
	if need.NeedBody {
		var err error
		if body, err = x.witnesses(ctx, [32]byte(need.BodyID), ps, storage.MaxCandidateBytes); err != nil {
			body = nil
			errs = append(errs, fmt.Errorf("successor body: %w", err))
		}
	}
	if len(need.Digest) == 32 {
		var err error
		if candidate, err = x.witnesses(ctx, [32]byte(need.Digest), ps, storage.MaxCandidateBytes); err != nil {
			candidate = nil
			errs = append(errs, fmt.Errorf("candidate: %w", err))
		}
	}
	staged, err := storage.CheckStagedEvidence(need, body, candidate)
	if err != nil {
		return storage.StagedEvidence{}, err
	}
	if len(errs) != 0 {
		return staged, errors.Join(append([]error{storage.ErrAssignmentEvidence}, errs...)...)
	}
	return staged, nil
}

// ensureHandoffEvidence completes the evidence of a control this store holds (the authenticated parent of a proposal, or the leader's): what
// is missing is fetched, checked and retained at once. An error means something is still missing; the caller proceeds, and the executor or
// the vote refuses what needs it (a deferred H, no committing vote), never guesses.
func (x *ConsensusManager) ensureHandoffEvidence(ctx context.Context, store evidenceHolder, control *evmroot.ControlState, peers func() []peer.ID) error {
	if store == nil || control == nil {
		return nil
	}
	need, err := store.HandoffEvidenceNeed(control)
	if err != nil || !need.Missing() {
		return err
	}
	staged, ferr := x.fetchHandoffEvidence(ctx, need, peers)
	if !staged.Empty() {
		if err := store.RetainStagedEvidence(staged); err != nil {
			return errors.Join(ferr, err)
		}
	}
	return ferr
}

// ensureBlockEvidence is ensureHandoffEvidence for a proposal about to be executed on its parent in the store, when the block can need it: it
// carries a Commit (the candidate), or its parent's handoff is committed (the body its committing vote derives the successor entry from). An
// Abort or any other block executes from the authenticated parent alone and never waits. A failure is logged only.
func (x *ConsensusManager) ensureBlockEvidence(ctx context.Context, store *storage.BlockStore, block *drctypes.BlockData) {
	if store == nil || block == nil {
		return
	}
	parent, err := store.Block(block.GetParentRound())
	if err != nil || parent == nil || parent.ShardState.Control == nil {
		return // the executor refuses a block without its parent
	}
	control := parent.ShardState.Control
	commit := block.Payload != nil && len(block.Payload.HandoffRecords) != 0 && storage.IsCommitRecord(block.Payload.HandoffRecords[0])
	if !commit && control.Phase != "committed" {
		return
	}
	if err := x.ensureHandoffEvidence(ctx, store, control, func() []peer.ID { return x.witnessPeers(block) }); err != nil {
		x.log.WarnContext(ctx, "handoff evidence unavailable", "round", block.Round, "phase", control.Phase, "error", err)
	}
}

// stageRecoveryEvidence fetches the evidence the committed head of a recovery response names and this root lacks, into memory only: the head
// is not authenticated until the staging has reconstructed its state root, so nothing it names is bound to a body id durably before that
// (#1381 review). The staging reads it through StagedEvidence.Overlay, and the caller retains it once the staging has validated the state. A
// failed fetch does not refuse the recovery: only a pending H (or a committing vote) needs the evidence, and that is refused where it is used.
func (x *ConsensusManager) stageRecoveryEvidence(ctx context.Context, head *drctypes.BlockData, control *evmroot.ControlState) storage.StagedEvidence {
	need, err := x.blockStore().HandoffEvidenceNeed(control)
	if err != nil || !need.Missing() {
		if err != nil {
			x.log.WarnContext(ctx, "recovery: handoff evidence of the committed head", "error", err)
		}
		return storage.StagedEvidence{}
	}
	staged, err := x.fetchHandoffEvidence(ctx, need, func() []peer.ID { return x.witnessPeers(head) })
	if err != nil {
		x.log.WarnContext(ctx, "recovery: the handoff evidence the committed head names is unavailable", "error", err)
	}
	return staged
}
