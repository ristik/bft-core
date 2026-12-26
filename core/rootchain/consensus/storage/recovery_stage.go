package storage

import (
	"bytes"
	"cmp"
	"crypto"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sync"

	"github.com/unicitynetwork/bft-go-base/types"

	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootrecords"
)

// RecoveryReplay holds the blocks to stage and install from a verified
// reply. First carries the proof for a head that must itself be executed
// from the local checkpoint. It is never a snapshot to install.
type RecoveryReplay struct {
	State *abdrc.StateMsg
	First *abdrc.CommittedBlock
	// Own is the local high QC if the request was for an older branch.
	Own         *rctypes.QuorumCert
	retained    []*ExecutedBlock
	Witnesses   Witnesses
	Companion   []byte
	AdvanceFrom uint64 // a partial replay must advance the local commit
}

// PrepareRecovery keeps the local commit unless the reply supplies a
// strictly newer checkpoint. A peer can be behind on commits and still
// have the entire certified path we need above our own head.
func (x *BlockStore) PrepareRecovery(state *abdrc.StateMsg, target uint64) (*RecoveryReplay, error) {
	if state == nil || state.CommittedHead == nil || state.CommittedHead.Block == nil {
		return nil, fmt.Errorf("%w: missing recovery head", abdrc.ErrRecoveryState)
	}
	h := state.CommittedHead
	current := x.tree().Root()
	floor := current.GetRound()
	if h.GetRound() < floor && target <= floor {
		return nil, fmt.Errorf("committed round %d is below the local commit %d and no newer target was requested", h.GetRound(), floor)
	}
	if err := state.CanRecoverToRound(target); err != nil {
		return nil, fmt.Errorf("state message not suitable for recovery: %w", err)
	}
	if h.GetRound() == floor && h.Anchor == nil {
		if err := CheckQcOfBlock(h.Qc, current); err != nil {
			return nil, fmt.Errorf("committed identity differs at round %d: %w", floor, err)
		}
	}
	// Preserve legacy replay (including its tentative leaf) for replies
	// it already accepted. A lower reply can only supply a certified path.
	if x.profile == ProfileLegacy && h.GetRound() >= floor && x.GetHighQc().GetRound() <= target {
		return &RecoveryReplay{State: &abdrc.StateMsg{CommittedHead: h, Pending: sortedPending(state.Pending)}}, nil
	}
	replay := &RecoveryReplay{State: &abdrc.StateMsg{CommittedHead: h}}
	if h.GetRound() <= floor || h.Block.Anchor != nil {
		local, err := x.GetState()
		if err != nil {
			return nil, err
		}
		replay.State.CommittedHead = local.CommittedHead
		if h.GetRound() > floor {
			if !local.CommittedHead.Anchor.Matches(h.Block.Anchor) {
				return nil, abdrc.ErrRecoveryEpoch
			}
			replay.First = h
		}
	}
	if err := replay.selectPath(state.Pending, target); err != nil {
		return nil, err
	}
	if own := x.GetHighQc(); own.GetRound() > target {
		// A checkpoint may already supply this QC without its child.
		// If we also have the body, do not lose it to a head-only reply.
		if own.GetRound() == replay.State.CommittedHead.CommitQc.GetRound() {
			if _, err := x.Block(own.GetRound()); err != nil {
				return replay, nil
			}
		}
		if err := x.keepCertifiedBranch(replay, own); err != nil {
			return nil, err
		}
	}
	return replay, nil
}

// An earlier certificate can be on a sibling branch. Its holder may be
// the only root able to answer us, while we alone hold the certificate
// needed to time out at our lock. Replay both paths, retaining our copy
// of their common ancestors. Never discard a higher QC on a missing link.
func (x *BlockStore) keepCertifiedBranch(p *RecoveryReplay, own *rctypes.QuorumCert) error {
	base := p.State.CommittedHead.GetRound()
	positions := make(map[uint64]int, len(p.State.Pending))
	for i, b := range p.State.Pending {
		positions[b.Round] = i
	}
	for r, qc := own.GetRound(), own; r != base; {
		b, err := x.Block(r)
		if err != nil || b == nil || b.GetParentRound() < base || b.GetParentRound() >= r {
			return fmt.Errorf("%w: local high certificate cannot reach round %d", abdrc.ErrRecoveryState, base)
		}
		if err := CheckQcOfBlock(qc, b); err != nil {
			return fmt.Errorf("local recovery branch: %w", err)
		}
		copyBlock := *b
		copyBlock.Qc = qc
		p.retained = append(p.retained, &copyBlock)
		if i, found := positions[r]; found {
			p.State.Pending[i] = b.BlockData
		} else {
			p.State.Pending = append(p.State.Pending, b.BlockData)
		}
		r, qc = b.GetParentRound(), b.BlockData.Qc
	}
	p.State.Pending = sortedPending(p.State.Pending)
	p.Own = own
	return nil
}

// RecoveryBranchStore supplies a temporary handle that writes the retained
// branch atomically with the replay root. A wrapper returns nil if its
// underlying store cannot provide this guarantee.
type RecoveryBranchStore interface {
	WithRecoveryBranch([]*ExecutedBlock) PersistentStore
}

// InstallReplay writes the replay base and any local certified branch in
// the same transaction. The temporary store handle is used for this write
// only. Subsequent commits use the ordinary retention policy.
func (x *BlockStore) InstallReplay(p *RecoveryReplay, below uint64) (*BlockStore, error) {
	db := x.storage
	if len(p.retained) > 0 {
		keeper, ok := db.(RecoveryBranchStore)
		if !ok {
			return nil, refusedBeforeWrite{ErrNoAtomicReplayCommit}
		}
		db = keeper.WithRecoveryBranch(p.retained)
		if db == nil {
			return nil, refusedBeforeWrite{ErrNoAtomicReplayCommit}
		}
	}
	var store *BlockStore
	var err error
	if p.State.CommittedHead.Anchor != nil {
		store, err = x.newFromAnchorState(p.State.CommittedHead, db, below)
	} else {
		store, err = newFromHead(x.hash, p.State.CommittedHead, db, x.orchestration, x.log, true, x.observed.Load(), x.genesis, below, p.Companion, x.profile)
	}
	if err != nil {
		return nil, err
	}
	store.storage, store.tree().blocksDB = x.storage, x.storage
	store.prefixSource = x.recordFetcher()
	return store, nil
}

// Each retained body is certified by the trigger, a child's parent QC,
// or the commit QC. Staging binds each link to local execution. In
// particular, a peer's uncertified tip cannot displace the signed proposal.
func (p *RecoveryReplay) selectPath(pending []*rctypes.BlockData, target uint64) error {
	floor := p.State.CommittedHead.GetRound()
	blocks := make(map[uint64]*rctypes.BlockData, len(pending))
	for _, b := range pending {
		if b.GetRound() <= floor {
			continue
		}
		if old := blocks[b.Round]; old != nil {
			a, err := old.Bytes()
			if err != nil {
				return err
			}
			other, err := b.Bytes()
			if err != nil || !bytes.Equal(a, other) {
				return fmt.Errorf("%w: conflicting recovery blocks at round %d", abdrc.ErrRecoveryState, b.Round)
			}
		}
		blocks[b.Round] = b
	}
	if first := p.First; first != nil {
		blocks[first.GetRound()] = first.Block
		child := blocks[first.GetRound()+1]
		if child == nil || child.GetParentRound() != first.GetRound() || first.CommitQc.GetRound() != child.Round {
			return fmt.Errorf("%w: missing consecutive child of first successor", abdrc.ErrRecoveryState)
		}
	}
	var path []*rctypes.BlockData
	for r := target; r != floor; {
		b := blocks[r]
		if b == nil || b.GetParentRound() < floor || b.GetParentRound() >= r {
			return fmt.Errorf("%w: round %d does not extend replay base %d", abdrc.ErrRecoveryState, r, floor)
		}
		path = append(path, b)
		r = b.GetParentRound()
	}
	slices.Reverse(path)
	// The QC that commits the head can certify a sibling of the
	// target branch after a timeout, or the target may be the head itself.
	if first := p.First; first != nil {
		if len(path) == 0 || path[0].Round != first.GetRound() {
			return fmt.Errorf("%w: target does not descend from first successor", abdrc.ErrRecoveryState)
		}
		if len(path) == 1 || path[1].Round != first.CommitQc.GetRound() {
			path = slices.Insert(path, 1, blocks[first.CommitQc.GetRound()])
		}
	} else if target == floor && p.State.CommittedHead.CommitQc != nil {
		if child := blocks[p.State.CommittedHead.CommitQc.GetRound()]; child != nil {
			path = append(path, child)
		}
	}
	p.State.Pending = path
	return nil
}

func sortedPending(blocks []*rctypes.BlockData) []*rctypes.BlockData {
	pending := slices.Clone(blocks)
	slices.SortFunc(pending, func(a, b *rctypes.BlockData) int { return cmp.Compare(a.GetRound(), b.GetRound()) })
	return pending
}

// StageReplay checks exactly the selected replay before the manager writes it.
func (x *BlockStore) StageReplay(replay *RecoveryReplay, target *rctypes.QuorumCert, evidence StagedEvidence,
	newVerifier func(*BlockStore) (IRChangeReqVerifier, error)) error {
	return validateRecoveryState(x.hash, replay.State, target.GetRound(), x.orchestration, evidence.Overlay(x.storage), newVerifier, x.log, x.genesis, x.profile, x, target, replay)
}

/*
ValidateRecoveryState checks a recovery state message completely, in memory, before the node writes, installs or
advances anything. It stages the recovery the way the consensus manager performs it (the committed head, then each
pending block in round order: process the QC it carries, execute the block) on a throw-away store and requires that

  - the committed head is bound to its authenticated root, configuration and last responses (NewRootBlock);
  - every pending block extends a block of the recovered tree (ancestry) and carries a QC of that parent whose round,
    parent round, epoch, timestamp and state root are the ones of the recovered parent, ie of what executing the
    blocks really gives - also when the QC is one the store would treat as already known;
  - the block certified by the head's commit QC (the round after the head) has the state root, epoch, timestamp and
    parent that QC certifies;
  - all blocks execute under the ordinary rules (verifier), and the block of the target round is there.

A tentative leaf (legacy replay or validation of a full state) is not certified by anything in the message: it is only executed under the ordinary
rules; its Timestamp, like its Author, has not been authenticated by the recovery message. When the proposal of the
tip's round arrives after the recovery the consensus manager compares the whole blocks (BlockStore.Add) and does not
vote on a mismatch. A later QC must bind the tip's timestamp (CheckQcOfBlock, also on the live path) before it
certifies the block; a QC whose epoch, timestamp, parent or root differ from the local block is not attached and
starts a recovery. The timestamps of blocks which are already certified are authenticated by their QC.

The Author of a recovered block is not authenticated, not even after a QC certifies it: RoundInfo commits to round,
epoch, time, parent and state root but not to the block hash or the author, and the state message carries no
proposer signature. Leader selection excludes
recent authors, so a recovering node can temporarily elect a different leader than its peers, reject an honest proposal
or send its vote elsewhere (a liveness limitation, safety rules and the state root binding are not affected). The
election is deliberately not changed for recovered authors only, nodes which saw the original proposal would not agree
with it.

"local" is read only (the trusted local genesis comes from it).

The staging runs the recovery the way the consensus manager performs it, with what the manager installs (handoff authority, control services, UTB
binding, the verifier), and intentionally leaves out what only the real store can answer for: the durable UTB retention, the P85 record log (the staging
store accepts appends without a log; the real store checks continuity, and EnsureRecordPrefix completes it before the head is installed), the control
cuts and the profile pin of the real store. The replay supplies temporary witnesses for each block it executes.
*/
func ValidateRecoveryState(hashAlg crypto.Hash, state *abdrc.StateMsg, toRound uint64, orchestration Orchestration, local PersistentStore,
	newVerifier func(*BlockStore) (IRChangeReqVerifier, error), log *slog.Logger, genesis GenesisPins, networkProfile ...uint64) error {
	profile, err := profileVersion(networkProfile)
	if err != nil {
		return err
	}
	return validateRecoveryState(hashAlg, state, toRound, orchestration, local, newVerifier, log, genesis, profile, nil, nil, nil)
}

func validateRecoveryState(hashAlg crypto.Hash, state *abdrc.StateMsg, toRound uint64, orchestration Orchestration, local PersistentStore,
	newVerifier func(*BlockStore) (IRChangeReqVerifier, error), log *slog.Logger, genesis GenesisPins, profile uint64, anchorStore *BlockStore, target *rctypes.QuorumCert, replay *RecoveryReplay) error {
	var first *abdrc.CommittedBlock
	if replay != nil {
		first = replay.First
	}
	if state == nil || state.CommittedHead == nil {
		return errors.New("recovery state without a committed head")
	}
	// the staging must not touch the message the real recovery uses
	raw, err := types.Cbor.Marshal(state)
	if err != nil {
		return fmt.Errorf("copying the state: %w", err)
	}
	var sm abdrc.StateMsg
	if err := types.Cbor.Unmarshal(raw, &sm); err != nil {
		return fmt.Errorf("copying the state: %w", err)
	}

	mem := newMemoryStore()
	mem.local = local
	// the staging store runs the recovery's profile: a store that holds the trusted genesis must have recorded it (pinProfile)
	if err := mem.SetNetworkProfile(profile); err != nil {
		return err
	}
	if local != nil && sm.CommittedHead.Anchor == nil {
		genesisBlock, err := trustedGenesis(local, hashAlg, orchestration, genesis, profile)
		if err != nil {
			return err
		}
		if err := mem.WriteBlock(genesisBlock, false); err != nil {
			return err
		}
	}
	var staged *BlockStore
	if anchorStore != nil && sm.CommittedHead.Anchor != nil {
		staged, err = anchorStore.newFromAnchorState(sm.CommittedHead, mem, 0)
	} else {
		staged, err = NewFromState(hashAlg, sm.CommittedHead, mem, orchestration, log, genesis, profile)
	}
	if err != nil {
		return fmt.Errorf("committed head: %w", err)
	}
	verifier, err := newVerifier(staged)
	if err != nil {
		return fmt.Errorf("verifier construction failed: %w", err)
	}
	// Only the real install and replay have a durable observation queue.
	staged.observed.Store(nil)
	head := sm.CommittedHead
	if target != nil && head.GetRound() == toRound {
		if err := checkRecoveryTarget(target, staged.tree().Root()); err != nil {
			return err
		}
	}
	pending := sortedPending(sm.Pending)
	for i, b := range pending {
		if b == nil || (b.Qc == nil && b.Anchor == nil) || (b.Qc != nil && b.Qc.VoteInfo == nil) {
			return fmt.Errorf("pending block %d has no QC", i)
		}
		parentRound := b.GetParentRound()
		parent, err := staged.Block(parentRound)
		if err != nil || parent == nil {
			return fmt.Errorf("pending block of round %d: parent round %d is not part of the recovered state", b.GetRound(), parentRound)
		}
		// The first successor of a verified anchor carries the anchor in place
		// of a parent QC. The reply verifier already matched that anchor.
		if b.Qc == nil {
			if b.Anchor == nil || !isEpochAnchorRoot(parent) {
				return fmt.Errorf("pending block %d has no QC", i)
			}
		} else {
			if err := CheckQcOfBlock(b.Qc, parent); err != nil {
				return fmt.Errorf("pending block of round %d: its QC does not certify the recovered block of round %d: %w", b.GetRound(), parentRound, err)
			}
			if _, err := staged.ProcessQc(b.Qc); err != nil {
				if i != 0 || !errors.Is(err, ErrCommitFailed) {
					return fmt.Errorf("pending block %d of round %d: processing its QC: %w", i, b.GetRound(), err)
				}
			}
		}
		var witnesses Witnesses
		if replay != nil {
			witnesses = replay.Witnesses
		}
		if _, err := staged.add(b, verifier, nil, nil, witnesses); err != nil {
			return fmt.Errorf("pending block %d of round %d: %w", i, b.GetRound(), err)
		}
		if first != nil {
			switch b.GetRound() {
			case first.GetRound():
				added, err := staged.Block(b.GetRound())
				if err != nil {
					return err
				}
				if err := validateRecoveredHead(first, added.RootHash, hashAlg, nil); err != nil {
					return fmt.Errorf("first successor: %w", err)
				}
			case first.CommitQc.GetRound():
				if _, err := staged.ProcessQc(first.CommitQc); err != nil {
					return fmt.Errorf("first successor commit: %w", err)
				}
			}
		}
		isTarget := target != nil && b.GetRound() == toRound
		isCommitChild := head.CommitQc != nil && b.GetRound() == head.CommitQc.GetRound()
		if isTarget || isCommitChild {
			added, err := staged.Block(b.GetRound())
			if err != nil || added == nil {
				return fmt.Errorf("pending block of round %d is not in the recovered tree", b.GetRound())
			}
			if isCommitChild {
				if err := CheckQcOfBlock(head.CommitQc, added); err != nil {
					return fmt.Errorf("pending block of round %d does not match the commit QC of the head: %w", b.GetRound(), err)
				}
			}
			if isTarget {
				if err := checkRecoveryTarget(target, added); err != nil {
					return err
				}
			}
		}
	}
	if replay != nil && replay.AdvanceFrom != 0 {
		if _, err := staged.ProcessQc(target); err != nil {
			return fmt.Errorf("staging recovery step: %w", err)
		}
		if staged.CommittedRound() <= replay.AdvanceFrom {
			return fmt.Errorf("%w: recovery step did not advance the commit", abdrc.ErrRecoveryState)
		}
	}
	if replay != nil && replay.Own != nil {
		if _, err := staged.ProcessQc(replay.Own); err != nil {
			return fmt.Errorf("staging local high QC: %w", err)
		}
	}
	if toRound > head.GetRound() {
		if b, err := staged.Block(toRound); err != nil || b == nil {
			return fmt.Errorf("the recovered state has no block for the target round %d", toRound)
		}
	}
	return nil
}

func checkRecoveryTarget(qc *rctypes.QuorumCert, block *ExecutedBlock) error {
	if err := CheckQcOfBlock(qc, block); err != nil {
		return fmt.Errorf("recovery target does not match its QC: %w", err)
	}
	if err := rctypes.VerifyTimestampProof(block.BlockData, qc); err != nil {
		return fmt.Errorf("recovery target timestamp: %w", err)
	}
	return nil
}

// CheckQcOfBlock requires that the QC certifies the block: its round, parent round, epoch, timestamp and state root
// are the ones of the block (the root being the one computed by executing it). It is the one predicate of recovery
// staging and of the live path (BlockTree.InsertQc and the consensus manager's admission check), so a QC is never
// attached to, nor taken as consistent with, a local block which differs in a field the QC authenticates.
//
// It is not an equality of the complete blocks: the QC commits neither to the block hash nor to the Author, so an
// author-only difference is not detected here (see the note on the Author in ValidateRecoveryState). Tuple equality
// is not QC authentication either, signatures and quorum are verified where the QC enters the node.
func CheckQcOfBlock(qc *rctypes.QuorumCert, b *ExecutedBlock) error {
	if qc == nil {
		return errors.New("QC or block missing")
	}
	return CheckVoteOfBlock(qc.VoteInfo, b)
}

// CheckVoteOfBlock binds a vote to the executed block before routing it.
// Its identity is exactly the one checked on receipt of a certificate.
func CheckVoteOfBlock(vi *rctypes.RoundInfo, b *ExecutedBlock) error {
	if vi == nil || b == nil || b.BlockData == nil {
		return errors.New("QC or block missing")
	}
	switch {
	case vi.RoundNumber != b.GetRound():
		return fmt.Errorf("QC is of round %d", vi.RoundNumber)
	case vi.ParentRoundNumber != b.GetParentRound():
		return fmt.Errorf("QC parent round %d, block parent round %d", vi.ParentRoundNumber, b.GetParentRound())
	case vi.Timestamp != b.BlockData.Timestamp:
		// the same refusal the timestamp proof gives (a block whose time the QC does not authenticate), so both give one sentinel
		return fmt.Errorf("QC epoch or timestamp differ from the block's: the timestamp is %d, the block's is %d: %w", vi.Timestamp, b.BlockData.Timestamp, rctypes.ErrTimestampProof)
	case vi.Epoch != b.BlockData.Epoch:
		return fmt.Errorf("QC epoch or timestamp differ from the block's: the epoch is %d, the block's is %d", vi.Epoch, b.BlockData.Epoch)
	case !bytes.Equal(vi.CurrentRootHash, b.RootHash):
		return fmt.Errorf("QC state root %X differs from the root %X of the block", []byte(vi.CurrentRootHash), []byte(b.RootHash))
	}
	return nil
}

// memoryStore is a PersistentStore which keeps everything in memory: the staging area of ValidateRecoveryState.
type memoryStore struct {
	m       sync.Mutex
	blocks  map[uint64]*ExecutedBlock
	vote    any
	tc      *rctypes.TimeoutCert
	profile uint64
	pinned  bool
	// artifacts are the handoff artifacts the staged blocks retain (a pending Freeze's body, receipts and candidate), by kind and body id.
	// A read the staging has not retained falls back to local, the node's own database, read only: a staged H reads the candidate the
	// node retained (or fetched) exactly as the real replay will (#1381).
	artifacts map[string][]byte
	local     PersistentStore
}

func newMemoryStore() *memoryStore {
	return &memoryStore{blocks: map[uint64]*ExecutedBlock{}, artifacts: map[string][]byte{}}
}

// storeArtifact stages a retained artifact under the durable store's conflict rule: bytes that differ from what the staging or the node's own
// database already holds under the body id are refused, as the durable write of the replay would refuse them (#1381 review).
func (s *memoryStore) storeArtifact(kind string, id, data []byte, local func() ([]byte, error)) error {
	if local != nil {
		held, err := local()
		if err != nil {
			return err
		}
		if len(held) != 0 && !bytes.Equal(held, data) {
			return fmt.Errorf("%w: different %s bytes under the same body id", ErrHandoffRecord, kind)
		}
	}
	s.m.Lock()
	defer s.m.Unlock()
	key := kind + string(id)
	if old, ok := s.artifacts[key]; ok && !bytes.Equal(old, data) {
		return fmt.Errorf("%w: different %s bytes under the same body id", ErrHandoffRecord, kind)
	}
	s.artifacts[key] = bytes.Clone(data)
	return nil
}

func (s *memoryStore) artifact(kind string, id []byte, local func() ([]byte, error)) ([]byte, error) {
	s.m.Lock()
	data, ok := s.artifacts[kind+string(id)]
	s.m.Unlock()
	if ok {
		return bytes.Clone(data), nil
	}
	if local == nil {
		return nil, nil
	}
	return local()
}

func (s *memoryStore) localBody(id []byte) func() ([]byte, error) {
	if l, ok := s.local.(interface{ HandoffBody([]byte) ([]byte, error) }); ok {
		return func() ([]byte, error) { return l.HandoffBody(id) }
	}
	return nil
}

func (s *memoryStore) localReceipts(id []byte) func() ([]byte, error) {
	if l, ok := s.local.(interface{ HandoffReceipts([]byte) ([]byte, error) }); ok {
		return func() ([]byte, error) { return l.HandoffReceipts(id) }
	}
	return nil
}

func (s *memoryStore) localCandidate(id []byte) func() ([]byte, error) {
	if l, ok := s.local.(candidateSource); ok {
		return func() ([]byte, error) { return l.HandoffCandidate(id) }
	}
	return nil
}

func (s *memoryStore) localVRCandidate(id []byte) func() ([]byte, error) {
	if l, ok := s.local.(vrCandidateSource); ok {
		return func() ([]byte, error) { return l.HandoffVRCandidate(id) }
	}
	return nil
}

func (s *memoryStore) StoreHandoffBody(id, body []byte) error {
	return s.storeArtifact("body", id, body, s.localBody(id))
}
func (s *memoryStore) HandoffBody(id []byte) ([]byte, error) {
	return s.artifact("body", id, s.localBody(id))
}
func (s *memoryStore) StoreHandoffReceipts(id, receipts []byte) error {
	return s.storeArtifact("receipts", id, receipts, s.localReceipts(id))
}
func (s *memoryStore) HandoffReceipts(id []byte) ([]byte, error) {
	if finalized, err := s.FinalizedFreeze(id); err != nil || finalized != nil {
		if err != nil {
			return nil, err
		}
		return finalized.Receipts, nil
	}
	return s.artifact("receipts", id, s.localReceipts(id))
}

func (s *memoryStore) StageFreezeEvidence(e FreezeEvidence) error {
	data, err := e.encode()
	if err != nil {
		return err
	}
	return s.storeArtifact("freeze", e.Ref.stageKey(), data, nil)
}

func (s *memoryStore) FinalizedFreeze(body []byte) (*FreezeEvidence, error) {
	data, err := s.artifact("finalized-freeze", body, nil)
	if err != nil || data != nil {
		var e FreezeEvidence
		if err != nil {
			return nil, err
		}
		return &e, types.Cbor.Unmarshal(data, &e)
	}
	if local, ok := s.local.(interface {
		FinalizedFreeze([]byte) (*FreezeEvidence, error)
	}); ok {
		return local.FinalizedFreeze(body)
	}
	return nil, nil
}

func (s *memoryStore) CommitBlockWithFreezes(block *ExecutedBlock, _ []rootrecords.Record, _ *CutEntry, obs []ObservationInput, freezes []FreezeEvidenceRef) error {
	if len(obs) > 0 {
		return ErrNoAtomicObservationCommit
	}
	s.m.Lock()
	defer s.m.Unlock()
	updates := make(map[string][]byte, len(freezes))
	for _, ref := range freezes {
		data := s.artifacts["freeze"+string(ref.stageKey())]
		var e FreezeEvidence
		if data == nil || types.Cbor.Unmarshal(data, &e) != nil || e.Ref != ref {
			return fmt.Errorf("%w: no matching staged evidence for the committed Freeze", ErrHandoffRecord)
		}
		key := "finalized-freeze" + string(ref.Body[:])
		if prior := s.artifacts[key]; prior != nil && !bytes.Equal(prior, data) {
			return fmt.Errorf("%w: conflicting finalized Freeze evidence", ErrHandoffRecord)
		}
		if prior := updates[key]; prior != nil && !bytes.Equal(prior, data) {
			return fmt.Errorf("%w: more than one Freeze for the committed body", ErrHandoffRecord)
		}
		if local, ok := s.local.(interface {
			FinalizedFreeze([]byte) (*FreezeEvidence, error)
		}); ok {
			held, err := local.FinalizedFreeze(ref.Body[:])
			if err != nil {
				return err
			}
			if held != nil && held.Ref != ref {
				return fmt.Errorf("%w: local finality names another Freeze", ErrHandoffRecord)
			}
		}
		updates[key] = data
	}
	for key, data := range updates {
		s.artifacts[key] = data
	}
	s.writeBlockLocked(block, true)
	return nil
}
func (s *memoryStore) StoreHandoffCandidate(id, candidate []byte) error {
	return s.storeArtifact("candidate", id, candidate, s.localCandidate(id))
}
func (s *memoryStore) HandoffCandidate(id []byte) ([]byte, error) {
	return s.artifact("candidate", id, s.localCandidate(id))
}
func (s *memoryStore) StoreHandoffVRCandidate(id, candidate []byte) error {
	return s.storeArtifact("vr", id, candidate, s.localVRCandidate(id))
}
func (s *memoryStore) HandoffVRCandidate(id []byte) ([]byte, error) {
	return s.artifact("vr", id, s.localVRCandidate(id))
}

func (s *memoryStore) LoadBlocks() ([]*ExecutedBlock, error) {
	s.m.Lock()
	defer s.m.Unlock()
	out := make([]*ExecutedBlock, 0, len(s.blocks))
	for _, b := range s.blocks {
		out = append(out, b)
	}
	slices.SortFunc(out, func(a, b *ExecutedBlock) int { return cmp.Compare(b.GetRound(), a.GetRound()) })
	return out, nil
}

func (s *memoryStore) WriteBlock(block *ExecutedBlock, root bool) error {
	s.m.Lock()
	defer s.m.Unlock()
	s.writeBlockLocked(block, root)
	return nil
}

// WriteRootReplay is the staging store's root write: the staging store is thrown away after the check, so it records no replay position.
func (s *memoryStore) WriteRootReplay(block *ExecutedBlock, below uint64) error {
	return s.WriteBlock(block, true)
}

func (s *memoryStore) writeBlockLocked(block *ExecutedBlock, root bool) {
	if root {
		for r := range s.blocks {
			if r < block.GetRound() {
				delete(s.blocks, r)
			}
		}
	}
	s.blocks[block.GetRound()] = block
}

func (s *memoryStore) WriteVote(vote any) error { s.vote = vote; return nil }
func (s *memoryStore) ReadLastVote() (any, error) {
	return s.vote, nil
}
func (s *memoryStore) WriteTC(tc *rctypes.TimeoutCert) error { s.tc = tc; return nil }
func (s *memoryStore) ReadLastTC() (*rctypes.TimeoutCert, error) {
	return s.tc, nil
}

// The staging store pins the profile of the recovery it validates (a handoff-profile recovery needs a store that can).
func (s *memoryStore) NetworkProfile() (uint64, bool, error) { return s.profile, s.pinned, nil }
func (s *memoryStore) SetNetworkProfile(profile uint64) error {
	s.profile, s.pinned = profile, true
	return nil
}

// The staged execution commits blocks that project source-log records: the staging store accepts them without a log. It validates the blocks and
// the QCs; the continuity of the retained log is the real store's to check, when the recovery is installed (and completed before, see
// BlockStore.EnsureRecordPrefix).
func (s *memoryStore) AppendRecords([]rootrecords.Record) error { return nil }
func (s *memoryStore) RecordCount() (uint64, error)             { return 0, nil }
func (s *memoryStore) Records(uint64, int) ([]rootrecords.Record, error) {
	return nil, nil
}

// Control cuts of staged commits are not retained either.
func (s *memoryStore) PutCut(CutEntry) error { return nil }
func (s *memoryStore) GetCut(CutKey) (DurableCut, error) {
	return DurableCut{}, ErrCutUnavailable
}
