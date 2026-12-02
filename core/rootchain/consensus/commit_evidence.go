package consensus

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
)

// evidenceHolder is the part of the block store that holds a handoff's evidence (bft-core#1381): the successor body and the bound candidate.
type evidenceHolder interface {
	HandoffEvidenceNeed(c *handoffstate.ControlState) (storage.EvidenceNeed, error)
	RetainStagedEvidence(e storage.StagedEvidence) error
}

// fetchHandoffEvidence fetches what need lacks from the other roots, content-addressed by the authenticated body id and candidate digest, and
// checks it against need; nothing is retained. A root that never executed the Freeze (it recovered from a committed head past it) holds the
// authenticated control but neither the body (the committing vote, its certificate and the finalized trust-base entry derive from it) nor the
// candidate (the executor refuses H without it rather than executing it as root-only). One deadline bounds the step, as for the witnesses.
// What could be had is returned with the error for what could not.
//
// Fetched bytes are kept in memory by their hash across attempts (rememberEvidence): bytes that hash to the requested identifier are those
// bytes whatever control named them, so this binds nothing to a body id, and nothing is durable until the caller retains the checked
// evidence. An attempt therefore asks only for what is still missing, with the whole budget: a body and a candidate that each fit one budget
// but not together are both had by the second attempt (#1381 review).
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
	fetch := func(what string, id []byte) []byte {
		hash := [32]byte(id)
		if data := x.rememberedEvidence(hash); data != nil {
			return data
		}
		data, err := x.fetchFromPeers(ctx, hash, ps)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", what, err))
			return nil
		}
		x.rememberEvidence(hash, data)
		return data
	}
	if need.NeedBody {
		body = fetch("successor body", need.BodyID)
	}
	if len(need.Digest) == 32 {
		candidate = fetch("candidate", need.Digest)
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

// maxRememberedEvidence bounds the fetched evidence kept in memory between attempts: a body and a candidate of a handoff or two, each at most
// storage.MaxCandidateBytes.
const maxRememberedEvidence = 4

// rememberEvidence keeps fetched bytes by their hash (checked here) for the next attempt.
func (x *ConsensusManager) rememberEvidence(hash [32]byte, data []byte) {
	if sha256.Sum256(data) != hash || len(data) > storage.MaxCandidateBytes {
		return
	}
	x.evidenceMu.Lock()
	defer x.evidenceMu.Unlock()
	if x.evidenceCache == nil {
		x.evidenceCache = map[[32]byte][]byte{}
	}
	if _, ok := x.evidenceCache[hash]; !ok && len(x.evidenceCache) >= maxRememberedEvidence {
		for h := range x.evidenceCache {
			delete(x.evidenceCache, h)
			break
		}
	}
	x.evidenceCache[hash] = bytes.Clone(data)
}

func (x *ConsensusManager) rememberedEvidence(hash [32]byte) []byte {
	x.evidenceMu.Lock()
	defer x.evidenceMu.Unlock()
	return bytes.Clone(x.evidenceCache[hash])
}

// fetchFromPeers asks the peers one at a time for the bytes of hash. The first peer asked may use the whole remaining deadline; a peer that
// fails before the deadline passes what is left to the next. The first position rotates per hash across attempts over the peers in a stable
// order (sorted by id, whatever order the caller lists them in, which for a voter starts with each proposal's author), and it advances only
// for an attempt that asked its first peer with time left (#1381 review). A slow or silent peer thus spends one attempt, and within as many
// attempts as there are peers every peer, a reachable holder among them, is asked first with the whole budget, so a transfer that fits the
// budget completes. (Equal shares per attempt could cut a holder off on every attempt when its transfer needs more than its share.)
func (x *ConsensusManager) fetchFromPeers(ctx context.Context, hash [32]byte, listed []peer.ID) ([]byte, error) {
	if len(listed) == 0 {
		return nil, errors.New("no peer to ask")
	}
	if err := ctx.Err(); err != nil {
		return nil, err // no time left: no attempt, the rotation stays
	}
	ps := slices.Clone(listed)
	slices.Sort(ps)
	ps = slices.Compact(ps)
	x.evidenceMu.Lock()
	if x.evidenceTurns == nil {
		x.evidenceTurns = map[[32]byte]uint64{}
	}
	turn := x.evidenceTurns[hash]
	if len(x.evidenceTurns) >= 64 {
		clear(x.evidenceTurns) // bounded: a restart of the rotation is harmless
	}
	x.evidenceTurns[hash] = turn + 1
	x.evidenceMu.Unlock()
	start := int(turn % uint64(len(ps)))
	var errs []error
	for i := range ps {
		if ctx.Err() != nil {
			errs = append(errs, ctx.Err())
			break
		}
		p := ps[(start+i)%len(ps)]
		data, err := x.witnesses(ctx, hash, []peer.ID{p}, storage.MaxCandidateBytes)
		if err == nil {
			return data, nil
		}
		errs = append(errs, fmt.Errorf("%s: %w", p, err))
	}
	return nil, errors.Join(errs...)
}

// ensureHandoffEvidence completes the evidence of a control this store holds (the authenticated parent of a proposal, or the leader's): what
// is missing is fetched, checked and retained at once. An error means something is still missing; the caller proceeds, and the executor or
// the vote refuses what needs it (a deferred H, no committing vote), never guesses.
func (x *ConsensusManager) ensureHandoffEvidence(ctx context.Context, store evidenceHolder, control *handoffstate.ControlState, peers func() []peer.ID) error {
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

// blockEvidenceStore is the part of the block store ensureBlockEvidence reads and completes.
type blockEvidenceStore interface {
	evidenceHolder
	Block(round uint64) (*storage.ExecutedBlock, error)
}

// ensureBlockEvidence is ensureHandoffEvidence for a proposal about to be executed (or, stored already, voted on) on its parent in the store,
// when the block can need it: it carries a Commit (the candidate), or its parent's handoff is committed (the body its committing vote derives
// the successor entry from). An Abort or any other block executes from the authenticated parent alone and never waits. The error is
// ErrAssignmentEvidence when a Commit's candidate is still missing, the one thing that would make the executor refuse the block; the live
// path only logs it, a recovery's vote refuses the proposal before anything is written (voteAfterRecovery).
func (x *ConsensusManager) ensureBlockEvidence(ctx context.Context, store blockEvidenceStore, block *drctypes.BlockData) error {
	if store == nil || block == nil {
		return nil
	}
	parent, err := store.Block(block.GetParentRound())
	if err != nil || parent == nil || parent.ShardState.Control == nil {
		return nil // the executor refuses a block without its parent
	}
	control := parent.ShardState.Control
	commit := block.Payload != nil && len(block.Payload.HandoffRecords) != 0 && storage.IsCommitRecord(block.Payload.HandoffRecords[0])
	if !commit && control.Phase != "committed" {
		return nil
	}
	if err := x.ensureHandoffEvidence(ctx, store, control, func() []peer.ID { return x.evidencePeersOf(block) }); err != nil {
		x.log.WarnContext(ctx, "handoff evidence unavailable", "round", block.Round, "phase", control.Phase, "error", err)
	}
	if !commit {
		return nil
	}
	need, err := store.HandoffEvidenceNeed(control)
	if err != nil {
		return err
	}
	if len(need.Digest) != 0 {
		return fmt.Errorf("%w: the candidate of the Commit's endorsed parent", storage.ErrAssignmentEvidence)
	}
	return nil
}

// stageRecoveryEvidence fetches the evidence the committed head of a recovery response names and this root lacks, into memory only: the head
// is not authenticated until the staging has reconstructed its state root, so nothing it names is bound to a body id durably before that
// (#1381 review). The staging reads it through StagedEvidence.Overlay, and the caller retains it once the staging has validated the state. A
// failed fetch does not refuse the recovery: only a pending H (or a committing vote) needs the evidence, and that is refused where it is used.
func (x *ConsensusManager) stageRecoveryEvidence(ctx context.Context, head *drctypes.BlockData, control *handoffstate.ControlState) storage.StagedEvidence {
	if x.stageEvidence != nil {
		return x.stageEvidence(ctx, head, control)
	}
	// read only: the head is not authenticated yet, so nothing it names is written, not even a view derived from retained v6 bytes (Held)
	need, err := x.blockStore().HandoffEvidenceNeedReadOnly(control)
	if err != nil {
		x.log.WarnContext(ctx, "recovery: handoff evidence of the committed head", "error", err)
		return storage.StagedEvidence{}
	}
	var staged storage.StagedEvidence
	if need.Missing() {
		if staged, err = x.fetchHandoffEvidence(ctx, need, func() []peer.ID { return x.evidencePeersOf(head) }); err != nil {
			x.log.WarnContext(ctx, "recovery: the handoff evidence the committed head names is unavailable", "error", err)
		}
	}
	if len(need.Held) != 0 {
		// the view of retained v6 bytes is derived in the staging and promoted with the rest
		staged.BodyID, staged.Digest, staged.Candidate = bytes.Clone(need.BodyID), bytes.Clone(control.CandidateDigest), need.Held
	}
	return staged
}

// recoveryEvidenceFor is the staged evidence of a recovery response's head as the staging may read it: evidence that conflicts with what the
// node database already holds under its body id is dropped, so the staging reads the durable value, exactly as the replay will (#1381 review).
func (x *ConsensusManager) recoveryEvidenceFor(ctx context.Context, rsp *abdrc.StateMsg) storage.StagedEvidence {
	evidence := x.stageRecoveryEvidence(ctx, rsp.CommittedHead.Block, rsp.CommittedHead.Control)
	if evidence.Empty() {
		return evidence
	}
	if err := evidence.ConflictsWith(x.blockStore().GetDB()); err != nil {
		x.log.WarnContext(ctx, "recovery: fetched handoff evidence conflicts with the retained one; the retained one is staged", "error", err)
		return storage.StagedEvidence{}
	}
	return evidence
}

// promoteRecoveryEvidence makes the staged evidence of an authenticated head durable before the head replaces this root's: a failure (a write
// error, a value the store refuses) refuses the recovery with nothing replaced, and a later recovery tries again (#1381 review).
func (x *ConsensusManager) promoteRecoveryEvidence(evidence storage.StagedEvidence) error {
	if evidence.Empty() {
		return nil
	}
	retain := x.blockStore().RetainStagedEvidence
	if x.retainEvidence != nil {
		retain = x.retainEvidence
	}
	if err := retain(evidence); err != nil {
		return fmt.Errorf("recovery: retaining the handoff evidence of the committed head: %w", err)
	}
	return nil
}

// evidencePeersOf are the roots handoff evidence is asked of: those of the block's epoch, its author first (witnessPeers).
func (x *ConsensusManager) evidencePeersOf(block *drctypes.BlockData) []peer.ID {
	if x.evidencePeers != nil {
		return x.evidencePeers(block)
	}
	return x.witnessPeers(block)
}
