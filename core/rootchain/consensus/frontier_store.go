package consensus

import (
	"errors"
	"fmt"
	"log/slog"
	"math"

	"github.com/unicitynetwork/bft-core/core/continuity/quality"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/signerjournal"
	"github.com/unicitynetwork/bft-core/core/rootrecords"
	"github.com/unicitynetwork/bft-go-base/types"
)

// frontierPersistentStore is installed only with the sampler. Both safety and
// block storage receive this same proxy, including recovery through GetDB.
type frontierPersistentStore struct {
	PersistentStore
	sampler *frontierSampler
	reader  frontierSafetyReader
}

// The optional store capabilities the root code asserts for on the block store or GetDB (`x.(...)`): the proxy must have each, or the
// assertion fails silently and the feature behind it is a no-op. A compile error here is the loud form of that loss.
// replayProofStore is the block store's capability assertion for the unproved replay record.
type replayProofStore interface {
	RecordReplayProofGap(storage.ReplayProofGap) error
	ReadReplayProofGap() (*storage.ReplayProofGap, error)
}

// unverifiedReplayStore is the import's withheld-window report: without the forwarding, `rootDB.MarkUnverifiedReplay` fails silently.
type unverifiedReplayStore interface {
	MarkUnverifiedReplay(storage.UnverifiedReplay) error
	UnverifiedReplay() (storage.UnverifiedReplay, bool, error)
}

// suffixReplayStore is the atomic staging of a checkpoint follower's suffix backfill: the observations of the rounds a jump passed over,
// written together with the record that says so.
type suffixReplayStore interface {
	StageSuffixReplay(belowEpoch, below, toEpoch, to uint64, in []storage.ObservationInput) (int, error)
	SuffixReplay() (*storage.SuffixReplay, error)
}

var _ interface {
	StoreHandoffBody([]byte, []byte) error
	HandoffBody([]byte) ([]byte, error)
	StoreHandoffReceipts([]byte, []byte) error
	HandoffReceipts([]byte) ([]byte, error)
	StoreHandoffCandidate([]byte, []byte) error
	HandoffCandidate([]byte) ([]byte, error)
	StoreHandoffVRCandidate([]byte, []byte) error
	HandoffVRCandidate([]byte) ([]byte, error)
	StoreHandoffCheckpoint(uint64, []byte) error
	HandoffCheckpoint(uint64) ([]byte, error)
	StageHandoffOutput(uint64, []byte, []byte) error
	HandoffOutput(uint64) ([]byte, []byte, error)
	StagedHandoffOutput(uint64, []byte) ([]byte, error)
	StoreHandoffEndorsement(uint64, []byte) error
	HandoffEndorsement(uint64) ([]byte, error)
	handoffBundleArchive
	epochAnchorSafetyStore
	InstallEpochAnchorRoot(*storage.ExecutedBlock, *drctypes.EpochAnchor, *storage.AnchorOwed) error
	storage.RecordStore
	storage.CutStore
	storage.BlockCommitter
	storage.RecoveryBranchStore
	storage.ObservationHistorySource
	unverifiedReplayStore
	replayProofStore
	suffixReplayStore
	storage.FreezeCommitter
	storage.HandoffCommitter
	storage.HandoffReplayCommitter
	storage.FreezeEvidenceStore
	storage.LastTCRounder
	storage.VoteBlockStore
	storage.RoundCertStore
	DecisionStorage
	RoundsDecisionStorage
	journalMirror
	signingStateReader
	signingSummaryReader
} = (*frontierPersistentStore)(nil)

// signingStateReader forwards the full retained signing inventory. Continuity
// checks use signingSummaryReader to avoid copying decision history.
type signingStateReader interface {
	PeekSigningState() (storage.SigningState, error)
}

// PeekSigningState forwards the retained signing state of the real store; it is a read, so it is never fenced and never latched.
func (s *frontierPersistentStore) PeekSigningState() (storage.SigningState, error) {
	store, ok := s.PersistentStore.(signingStateReader)
	if !ok {
		return storage.SigningState{}, errors.New("the signing store cannot report its retained state")
	}
	return store.PeekSigningState()
}

type signingSummaryReader interface {
	PeekSigningSummary(audit bool) (storage.SigningState, error)
}

func (s *frontierPersistentStore) PeekSigningSummary(audit bool) (storage.SigningState, error) {
	store, ok := s.PersistentStore.(signingSummaryReader)
	if !ok {
		return storage.SigningState{}, errors.New("the signing store cannot report its retained state")
	}
	return store.PeekSigningSummary(audit)
}

// LastTCRound forwards the cheap stored-TC round of the real store; otherwise it decodes the stored TC.
func (s *frontierPersistentStore) LastTCRound() (uint64, bool, error) {
	if store, ok := s.PersistentStore.(storage.LastTCRounder); ok {
		return store.LastTCRound()
	}
	tc, err := s.ReadLastTC()
	if err != nil || tc == nil {
		return 0, false, err
	}
	return tc.GetRound(), true, nil
}

// The blocks kept with the votes. A store without them keeps none.
func (s *frontierPersistentStore) StageVoteBlocks(branch storage.VoteBranch, lock uint64, log *slog.Logger) error {
	if store, ok := s.PersistentStore.(storage.VoteBlockStore); ok {
		return store.StageVoteBlocks(branch, lock, log)
	}
	return nil
}

func (s *frontierPersistentStore) VoteBlocks(epoch uint64) (map[uint64]*drctypes.BlockData, error) {
	if store, ok := s.PersistentStore.(storage.VoteBlockStore); ok {
		return store.VoteBlocks(epoch)
	}
	return nil, nil
}

func (s *frontierPersistentStore) SyncedRound() (uint64, error) {
	if store, ok := s.PersistentStore.(storage.VoteBlockStore); ok {
		return store.SyncedRound()
	}
	return math.MaxUint64, nil // nothing to keep
}

func (s *frontierPersistentStore) StageRoundTC(tc *drctypes.TimeoutCert) {
	if store, ok := s.PersistentStore.(storage.RoundCertStore); ok {
		store.StageRoundTC(tc)
	}
}

func (s *frontierPersistentStore) RoundTC() (*drctypes.TimeoutCert, error) {
	if store, ok := s.PersistentStore.(storage.RoundCertStore); ok {
		return store.RoundTC()
	}
	return nil, nil
}

func (s *frontierPersistentStore) fault(err error) error {
	if err != nil {
		s.sampler.latchFault(fmt.Errorf("safety store write: %w", err))
	}
	return err
}
func (s *frontierPersistentStore) SetHighestVotedRound(round uint64) error {
	return s.fault(s.PersistentStore.SetHighestVotedRound(round))
}
func (s *frontierPersistentStore) SetHighestQcRound(qcRound, votedRound uint64) error {
	return s.fault(s.PersistentStore.SetHighestQcRound(qcRound, votedRound))
}

// SignedDecision and RecordSignedDecision forward the one-decision store that the safety module finds by interface; embedding
// the PersistentStore interface alone would hide them.
func (s *frontierPersistentStore) SignedDecision(kind storage.DecisionKind, epoch, round uint64) ([]byte, []byte, error) {
	store, ok := s.PersistentStore.(DecisionStorage)
	if !ok {
		return nil, nil, s.fault(errors.New("durable decision store unavailable"))
	}
	return store.SignedDecision(kind, epoch, round)
}
func (s *frontierPersistentStore) RecordSignedDecision(kind storage.DecisionKind, epoch, round uint64, statement, message []byte) ([]byte, error) {
	store, ok := s.PersistentStore.(DecisionStorage)
	if !ok {
		return nil, s.fault(errors.New("durable decision store unavailable"))
	}
	recorded, err := store.RecordSignedDecision(kind, epoch, round, statement, message)
	if errors.Is(err, storage.ErrDecisionConflict) {
		return nil, err // a refusal, not a storage fault
	}
	if err != nil {
		return nil, s.fault(err)
	}
	return recorded, nil
}

// RecordSignedDecisionWithRounds forwards the real store's one-write decision, its rounds and its last vote; a real store without it gets the
// decision and the rounds written in turn (the safety module's own fallback order), and its last vote when the message is sent.
func (s *frontierPersistentStore) RecordSignedDecisionWithRounds(kind storage.DecisionKind, epoch, round uint64, statement, message []byte, qcRound, votedRound uint64) ([]byte, error) {
	store, ok := s.PersistentStore.(RoundsDecisionStorage)
	if !ok {
		recorded, err := s.RecordSignedDecision(kind, epoch, round, statement, message)
		if err != nil {
			return nil, err
		}
		if kind != storage.DecisionVote {
			err = s.SetHighestVotedRound(votedRound)
		} else {
			err = s.SetHighestQcRound(qcRound, votedRound)
		}
		if err != nil {
			return nil, err
		}
		return recorded, nil
	}
	recorded, err := store.RecordSignedDecisionWithRounds(kind, epoch, round, statement, message, qcRound, votedRound)
	if errors.Is(err, storage.ErrDecisionConflict) || errors.Is(err, storage.ErrBelowMark) || errors.Is(err, storage.ErrDecisionEpoch) {
		return nil, err // a refusal, not a storage fault
	}
	if err != nil {
		return nil, s.fault(err)
	}
	return recorded, nil
}

func (s *frontierPersistentStore) MirrorJournalDecision(j *signerjournal.Journal, kind storage.DecisionKind, epoch, round, qcRound, votedRound uint64) error {
	store, ok := s.PersistentStore.(journalMirror)
	if !ok {
		return s.fault(errors.New("journal mirror unavailable"))
	}
	err := store.MirrorJournalDecision(j, kind, epoch, round, qcRound, votedRound)
	if errors.Is(err, storage.ErrDecisionConflict) || errors.Is(err, storage.ErrDecisionEpoch) {
		return err
	}
	return s.fault(err)
}

// The P85 record log is retained by the block store when a block commits; the proxy forwards it, latching a fault on a failed append,
// and refuses (also latching) when the real store has no log, which commit then reports as a hard error.
func (s *frontierPersistentStore) AppendRecords(recs []rootrecords.Record) error {
	store, ok := s.PersistentStore.(storage.RecordStore)
	if !ok {
		return s.fault(storage.ErrNoRecordStore)
	}
	return s.fault(store.AppendRecords(recs))
}
func (s *frontierPersistentStore) RecordCount() (uint64, error) {
	store, ok := s.PersistentStore.(storage.RecordStore)
	if !ok {
		return 0, storage.ErrNoRecordStore
	}
	return store.RecordCount()
}
func (s *frontierPersistentStore) Records(from uint64, max int) ([]rootrecords.Record, error) {
	store, ok := s.PersistentStore.(storage.RecordStore)
	if !ok {
		return nil, storage.ErrNoRecordStore
	}
	return store.Records(from, max)
}

// The control cuts are retained with the commit; the proxy forwards them with the same fault latch.
func (s *frontierPersistentStore) PutCut(e storage.CutEntry) error {
	store, ok := s.PersistentStore.(storage.CutStore)
	if !ok {
		return s.fault(storage.ErrNoCutStore)
	}
	return s.fault(store.PutCut(e))
}
func (s *frontierPersistentStore) GetCut(key storage.CutKey) (storage.DurableCut, error) {
	store, ok := s.PersistentStore.(storage.CutStore)
	if !ok {
		return storage.DurableCut{}, storage.ErrCutUnavailable
	}
	return store.GetCut(key)
}

// CommitBlock forwards the atomic commit when the real store has one; otherwise it falls back to the separate writes.
func (s *frontierPersistentStore) CommitBlock(block *storage.ExecutedBlock, recs []rootrecords.Record, cut *storage.CutEntry, obs []storage.ObservationInput) error {
	if store, ok := s.PersistentStore.(storage.BlockCommitter); ok {
		return s.fault(store.CommitBlock(block, recs, cut, obs))
	}
	if len(obs) > 0 {
		return s.fault(storage.ErrNoAtomicObservationCommit)
	}
	// the real store cannot commit atomically: the same writes in the order a crash repeats idempotently
	if len(recs) > 0 {
		if err := s.AppendRecords(recs); err != nil {
			return err
		}
	}
	if cut != nil {
		if err := s.PutCut(*cut); err != nil {
			return err
		}
	}
	return s.WriteBlock(block, true)
}

// Keep the sampler on the temporary replay handle without changing the live store.
func (s *frontierPersistentStore) WithRecoveryBranch(branch []*storage.ExecutedBlock) storage.PersistentStore {
	keeper, ok := s.PersistentStore.(storage.RecoveryBranchStore)
	if !ok {
		return nil
	}
	store, ok := keeper.WithRecoveryBranch(branch).(PersistentStore)
	if !ok {
		return nil
	}
	replay := *s
	replay.PersistentStore = store
	return &replay
}

func (s *frontierPersistentStore) WriteRootReplay(block *storage.ExecutedBlock, below uint64) error {
	return s.fault(s.PersistentStore.WriteRootReplay(block, below))
}

// CommitBlockReplay preserves the atomic head and replay obligation through
// the frontier wrapper used by production roots.
func (s *frontierPersistentStore) CommitBlockReplay(block *storage.ExecutedBlock, below uint64, obs []storage.ObservationInput) error {
	store, ok := s.PersistentStore.(storage.BlockReplayCommitter)
	if !ok {
		return storage.ErrNoAtomicReplayCommit
	}
	return s.fault(store.CommitBlockReplay(block, below, obs))
}

func (s *frontierPersistentStore) CommitBlockReplayWithHandoffCheckpoint(block *storage.ExecutedBlock, below uint64,
	obs []storage.ObservationInput, checkpoint []byte) error {
	if store, ok := s.PersistentStore.(storage.HandoffReplayCommitter); ok {
		return s.fault(store.CommitBlockReplayWithHandoffCheckpoint(block, below, obs, checkpoint))
	}
	var err error
	switch {
	case len(obs) == 0 && below != 0:
		err = s.WriteRootReplay(block, below)
	case len(obs) == 0:
		err = s.WriteBlock(block, true)
	default:
		err = s.CommitBlockReplay(block, below, obs)
	}
	if err != nil {
		return err
	}
	return s.fault(s.StoreHandoffCheckpoint(block.ShardState.Control.Epoch+1, checkpoint))
}

func (s *frontierPersistentStore) CommitBlockWithFreezes(block *storage.ExecutedBlock, recs []rootrecords.Record, cut *storage.CutEntry,
	obs []storage.ObservationInput, freezes []storage.FreezeEvidenceRef) error {
	store, ok := s.PersistentStore.(storage.FreezeCommitter)
	if !ok {
		return s.fault(storage.ErrHandoffRecord)
	}
	return s.fault(store.CommitBlockWithFreezes(block, recs, cut, obs, freezes))
}

func (s *frontierPersistentStore) CommitBlockWithHandoffCheckpoint(block *storage.ExecutedBlock, recs []rootrecords.Record, cut *storage.CutEntry,
	obs []storage.ObservationInput, freezes []storage.FreezeEvidenceRef, checkpoint []byte) error {
	if store, ok := s.PersistentStore.(storage.HandoffCommitter); ok {
		return s.fault(store.CommitBlockWithHandoffCheckpoint(block, recs, cut, obs, freezes, checkpoint))
	}
	if err := s.StoreHandoffCheckpoint(block.ShardState.Control.Epoch+1, checkpoint); err != nil {
		return s.fault(err)
	}
	if len(freezes) != 0 {
		return s.CommitBlockWithFreezes(block, recs, cut, obs, freezes)
	}
	return s.CommitBlock(block, recs, cut, obs)
}

func (s *frontierPersistentStore) StageFreezeEvidence(e storage.FreezeEvidence) error {
	store, ok := s.PersistentStore.(storage.FreezeEvidenceStore)
	if !ok {
		return s.fault(storage.ErrHandoffRecord)
	}
	return s.fault(store.StageFreezeEvidence(e))
}

func (s *frontierPersistentStore) FinalizedFreeze(body []byte) (*storage.FreezeEvidence, error) {
	store, ok := s.PersistentStore.(interface {
		FinalizedFreeze([]byte) (*storage.FreezeEvidence, error)
	})
	if !ok {
		return nil, nil
	}
	return store.FinalizedFreeze(body)
}

// The control witnesses are immutable evidence retained by hash; the proxy forwards them with the same fault latch.
func (s *frontierPersistentStore) StoreWitness(hash [32]byte, data []byte) error {
	store, ok := s.PersistentStore.(storage.WitnessStore)
	if !ok {
		return s.fault(storage.ErrNoWitnessStore)
	}
	return s.fault(store.StoreWitness(hash, data))
}
func (s *frontierPersistentStore) Witness(hash [32]byte) ([]byte, error) {
	store, ok := s.PersistentStore.(storage.WitnessStore)
	if !ok {
		return nil, storage.ErrNoWitnessStore
	}
	return store.Witness(hash)
}

func (s *frontierPersistentStore) HasReplicaWitness(hash [32]byte) (bool, error) {
	if db, ok := s.PersistentStore.(interface {
		HasReplicaWitness([32]byte) (bool, error)
	}); ok {
		return db.HasReplicaWitness(hash)
	}
	return s.HasWitness(hash)
}

func (s *frontierPersistentStore) HasWitness(hash [32]byte) (bool, error) {
	store, ok := s.PersistentStore.(storage.WitnessStore)
	if !ok {
		return false, storage.ErrNoWitnessStore
	}
	return store.HasWitness(hash)
}

func (s *frontierPersistentStore) WriteBlock(block *storage.ExecutedBlock, root bool) error {
	return s.fault(s.PersistentStore.WriteBlock(block, root))
}
func (s *frontierPersistentStore) WriteVote(vote any) error {
	return s.fault(s.PersistentStore.WriteVote(vote))
}
func (s *frontierPersistentStore) WriteTC(tc *drctypes.TimeoutCert) error {
	return s.fault(s.PersistentStore.WriteTC(tc))
}
func (s *frontierPersistentStore) ReadSafetySnapshot() (storage.SafetySnapshot, error) {
	return s.reader.ReadSafetySnapshot()
}

func (s *frontierPersistentStore) InstallEpochAnchorSafety(a *drctypes.EpochAnchor) error {
	store, ok := s.PersistentStore.(interface {
		InstallEpochAnchorSafety(*drctypes.EpochAnchor) error
	})
	if !ok {
		return s.fault(errors.New("durable epoch anchor safety store unavailable"))
	}
	return s.fault(store.InstallEpochAnchorSafety(a))
}

func (s *frontierPersistentStore) ReadEpochAnchorSafety() (*drctypes.EpochAnchor, error) {
	store, ok := s.PersistentStore.(interface {
		ReadEpochAnchorSafety() (*drctypes.EpochAnchor, error)
	})
	if !ok {
		return nil, errors.New("durable epoch anchor safety store unavailable")
	}
	return store.ReadEpochAnchorSafety()
}

// The proxy must not narrow what the code under it can discover. The handoff profile asserts for these
// optional capabilities on the store (the retained freeze companions and bundles, the atomic epoch-anchor
// root); a plain embedded interface would hide every one of them from a root that runs the frontier sampler,
// which is every root in default startup. Each method forwards to the real store; when the real store lacks
// the capability the result is exactly what the asserting caller does on a failed assertion.

// The network profile pin is the exception to the rule above: there is no fallback. A store that cannot report or record its profile
// is not pinned, and a pin that is silently skipped is no pin (storage.pinProfile refuses a handoff-profile store that does not expose it).
func (s *frontierPersistentStore) NetworkProfile() (uint64, bool, error) {
	if store, ok := s.PersistentStore.(interface{ NetworkProfile() (uint64, bool, error) }); ok {
		return store.NetworkProfile()
	}
	return 0, false, storage.ErrProfilePinUnsupported
}

func (s *frontierPersistentStore) SetNetworkProfile(profile uint64) error {
	if store, ok := s.PersistentStore.(interface{ SetNetworkProfile(uint64) error }); ok {
		return store.SetNetworkProfile(profile)
	}
	return storage.ErrProfilePinUnsupported
}

// StoreHandoffEndorsement has no fallback either: an epoch that endorses final handoffs installs nothing without the certificate.
func (s *frontierPersistentStore) StoreHandoffEndorsement(epoch uint64, data []byte) error {
	if store, ok := s.PersistentStore.(interface {
		StoreHandoffEndorsement(uint64, []byte) error
	}); ok {
		return store.StoreHandoffEndorsement(epoch, data)
	}
	return storage.ErrHandoffRecord
}

func (s *frontierPersistentStore) HandoffEndorsement(epoch uint64) ([]byte, error) {
	if store, ok := s.PersistentStore.(interface {
		HandoffEndorsement(uint64) ([]byte, error)
	}); ok {
		return store.HandoffEndorsement(epoch)
	}
	return nil, nil
}

func (s *frontierPersistentStore) StoreHandoffBody(id, body []byte) error {
	if store, ok := s.PersistentStore.(interface{ StoreHandoffBody([]byte, []byte) error }); ok {
		return store.StoreHandoffBody(id, body)
	}
	return nil // callers skip the retention when the store has no archive
}

func (s *frontierPersistentStore) HandoffBody(id []byte) ([]byte, error) {
	if store, ok := s.PersistentStore.(interface{ HandoffBody([]byte) ([]byte, error) }); ok {
		return store.HandoffBody(id)
	}
	return nil, storage.ErrAssignmentHistory
}

func (s *frontierPersistentStore) StoreHandoffReceipts(id, receipts []byte) error {
	if store, ok := s.PersistentStore.(interface{ StoreHandoffReceipts([]byte, []byte) error }); ok {
		return store.StoreHandoffReceipts(id, receipts)
	}
	return storage.ErrHandoffRecord
}

func (s *frontierPersistentStore) CommittedPrepareCompanion(record []byte) ([]byte, error) {
	if store, ok := s.PersistentStore.(interface{ CommittedPrepareCompanion([]byte) ([]byte, error) }); ok {
		return store.CommittedPrepareCompanion(record)
	}
	return nil, nil
}

func (s *frontierPersistentStore) HandoffReceipts(id []byte) ([]byte, error) {
	if store, ok := s.PersistentStore.(interface{ HandoffReceipts([]byte) ([]byte, error) }); ok {
		return store.HandoffReceipts(id)
	}
	return nil, storage.ErrHandoffRecord
}

func (s *frontierPersistentStore) StoreHandoffCandidate(id, candidate []byte) error {
	if store, ok := s.PersistentStore.(interface{ StoreHandoffCandidate([]byte, []byte) error }); ok {
		return store.StoreHandoffCandidate(id, candidate)
	}
	return storage.ErrAssignmentHistory
}

func (s *frontierPersistentStore) HandoffCandidate(id []byte) ([]byte, error) {
	if store, ok := s.PersistentStore.(interface{ HandoffCandidate([]byte) ([]byte, error) }); ok {
		return store.HandoffCandidate(id)
	}
	return nil, nil // callers treat a store with no candidates as having none
}

func (s *frontierPersistentStore) StoreHandoffVRCandidate(id, candidate []byte) error {
	if store, ok := s.PersistentStore.(interface{ StoreHandoffVRCandidate([]byte, []byte) error }); ok {
		return store.StoreHandoffVRCandidate(id, candidate)
	}
	return storage.ErrAssignmentHistory
}

func (s *frontierPersistentStore) HandoffVRCandidate(id []byte) ([]byte, error) {
	if store, ok := s.PersistentStore.(interface{ HandoffVRCandidate([]byte) ([]byte, error) }); ok {
		return store.HandoffVRCandidate(id)
	}
	return nil, nil
}

// StoreHandoffCheckpoint and HandoffCheckpoint forward the canonical handoff checkpoint. Without them the block tree sees no checkpoint
// retention, captures nothing, and serves the current root, which is the committing block only until the next commit.
func (s *frontierPersistentStore) StoreHandoffCheckpoint(epoch uint64, data []byte) error {
	if store, ok := s.PersistentStore.(interface{ StoreHandoffCheckpoint(uint64, []byte) error }); ok {
		return store.StoreHandoffCheckpoint(epoch, data)
	}
	return storage.ErrHandoffRecord
}

func (s *frontierPersistentStore) HandoffCheckpoint(epoch uint64) ([]byte, error) {
	if store, ok := s.PersistentStore.(interface{ HandoffCheckpoint(uint64) ([]byte, error) }); ok {
		return store.HandoffCheckpoint(epoch)
	}
	return nil, storage.ErrHandoffRecord
}

// StageHandoffOutput, HandoffOutput and StagedHandoffOutput forward the output of a final handoff record, staged by branch and promoted with the
// checkpoint.
func (s *frontierPersistentStore) StageHandoffOutput(epoch uint64, root, output []byte) error {
	if store, ok := s.PersistentStore.(interface {
		StageHandoffOutput(uint64, []byte, []byte) error
	}); ok {
		return store.StageHandoffOutput(epoch, root, output)
	}
	return storage.ErrHandoffRecord
}

func (s *frontierPersistentStore) HandoffOutput(epoch uint64) ([]byte, []byte, error) {
	if store, ok := s.PersistentStore.(interface {
		HandoffOutput(uint64) ([]byte, []byte, error)
	}); ok {
		return store.HandoffOutput(epoch)
	}
	return nil, nil, storage.ErrHandoffRecord
}

func (s *frontierPersistentStore) StagedHandoffOutput(epoch uint64, root []byte) ([]byte, error) {
	if store, ok := s.PersistentStore.(interface {
		StagedHandoffOutput(uint64, []byte) ([]byte, error)
	}); ok {
		return store.StagedHandoffOutput(epoch, root)
	}
	return nil, storage.ErrHandoffRecord
}

func (s *frontierPersistentStore) StoreHandoffBundle(epoch uint64, data []byte) error {
	if store, ok := s.PersistentStore.(handoffBundleArchive); ok {
		return store.StoreHandoffBundle(epoch, data)
	}
	return nil
}

func (s *frontierPersistentStore) HandoffBundle(epoch uint64) ([]byte, error) {
	if store, ok := s.PersistentStore.(handoffBundleArchive); ok {
		return store.HandoffBundle(epoch)
	}
	return nil, nil
}

// CheckpointImportPending forwards the real store's mark of an unfinished checkpoint import; a store without one has none.
func (s *frontierPersistentStore) CheckpointImportPending() (uint64, bool, error) {
	if store, ok := s.PersistentStore.(interface {
		CheckpointImportPending() (uint64, bool, error)
	}); ok {
		return store.CheckpointImportPending()
	}
	return 0, false, nil
}

// InstallEpochAnchorRoot replaces the stored committed root, so its failure is a persistence fault.
func (s *frontierPersistentStore) InstallEpochAnchorRoot(block *storage.ExecutedBlock, a *drctypes.EpochAnchor, owed *storage.AnchorOwed) error {
	store, ok := s.PersistentStore.(interface {
		InstallEpochAnchorRoot(*storage.ExecutedBlock, *drctypes.EpochAnchor, *storage.AnchorOwed) error
	})
	if !ok {
		return errors.New("atomic epoch anchor storage unavailable")
	}
	return s.fault(store.InstallEpochAnchorRoot(block, a, owed))
}

// PendingObservations and AckObservation forward the durable observation queue of the real store.
func (s *frontierPersistentStore) PendingObservations(max int) ([]storage.ObservationInput, storage.ObservationCursor, error) {
	if q, ok := s.PersistentStore.(storage.ObservationQueue); ok {
		return q.PendingObservations(max)
	}
	return nil, storage.ObservationCursor{}, storage.ErrAssignmentHistory
}

func (s *frontierPersistentStore) AckObservation(id storage.ObservationID, prev [32]byte) error {
	if q, ok := s.PersistentStore.(storage.ObservationQueue); ok {
		return q.AckObservation(id, prev)
	}
	return storage.ErrAssignmentHistory
}

// ObservationHistory forwards the acknowledged window the replay export reads. Every root runs the sampler, so a method the proxy does not
// forward is invisible to the `x.(ObservationHistorySource)` assertion in BlockStore.ObservationHistory, and the export then reports that the
// store retains nothing — which is what a live checkpoint archive hit before this forwarder existed.
func (s *frontierPersistentStore) ObservationHistory(fromEpoch, fromRound, toEpoch, toRound uint64, max int) ([]storage.ObservationInput, error) {
	if h, ok := s.PersistentStore.(storage.ObservationHistorySource); ok {
		return h.ObservationHistory(fromEpoch, fromRound, toEpoch, toRound, max)
	}
	return nil, fmt.Errorf("%w: the persistent store retains no observation history", storage.ErrObservationHistory)
}

// StageSuffixReplay and SuffixReplay forward the atomic staging of a suffix backfill and the record it writes: a checkpoint follower's
// reconstruction of the rounds a QC jump passed over goes through the same store every commit does.
func (s *frontierPersistentStore) StageSuffixReplay(belowEpoch, below, toEpoch, to uint64, in []storage.ObservationInput) (int, error) {
	stager, ok := s.PersistentStore.(suffixReplayStore)
	if !ok {
		return 0, storage.ErrNoAtomicObservationCommit
	}
	return stager.StageSuffixReplay(belowEpoch, below, toEpoch, to, in)
}

func (s *frontierPersistentStore) SuffixReplay() (*storage.SuffixReplay, error) {
	stager, ok := s.PersistentStore.(suffixReplayStore)
	if !ok {
		return nil, nil
	}
	return stager.SuffixReplay()
}

// MarkUnverifiedReplay and UnverifiedReplay forward the withheld-window report of an import.
func (s *frontierPersistentStore) MarkUnverifiedReplay(u storage.UnverifiedReplay) error {
	if r, ok := s.PersistentStore.(unverifiedReplayStore); ok {
		return s.fault(r.MarkUnverifiedReplay(u))
	}
	return errors.New("the persistent store keeps no replay record")
}

func (s *frontierPersistentStore) UnverifiedReplay() (storage.UnverifiedReplay, bool, error) {
	if r, ok := s.PersistentStore.(unverifiedReplayStore); ok {
		return r.UnverifiedReplay()
	}
	return storage.UnverifiedReplay{}, false, nil
}

func (s *frontierPersistentStore) RecordReplayProofGap(gap storage.ReplayProofGap) error {
	if r, ok := s.PersistentStore.(interface {
		RecordReplayProofGap(storage.ReplayProofGap) error
	}); ok {
		return s.fault(r.RecordReplayProofGap(gap))
	}
	return errors.New("the persistent store keeps no replay record")
}

func (s *frontierPersistentStore) ReadReplayProofGap() (*storage.ReplayProofGap, error) {
	if r, ok := s.PersistentStore.(interface {
		ReadReplayProofGap() (*storage.ReplayProofGap, error)
	}); ok {
		return r.ReadReplayProofGap()
	}
	return nil, errors.New("the persistent store keeps no replay record")
}

// QualityPair serves the exact retained preimage used by quality restoration
// and by the shard's certification response fetcher.
func (s *frontierPersistentStore) QualityPair(network types.NetworkID, partition types.PartitionID, shard types.ShardID, hash [32]byte) ([]byte, error) {
	if store, ok := s.PersistentStore.(interface {
		QualityPair(types.NetworkID, types.PartitionID, types.ShardID, [32]byte) ([]byte, error)
	}); ok {
		return store.QualityPair(network, partition, shard, hash)
	}
	return nil, quality.ErrMissing
}

func (s *frontierPersistentStore) ReadCheckpointReplayGap() (*storage.CheckpointReplayGap, error) {
	if store, ok := s.PersistentStore.(interface {
		ReadCheckpointReplayGap() (*storage.CheckpointReplayGap, error)
	}); ok {
		return store.ReadCheckpointReplayGap()
	}
	return nil, nil
}

func (s *frontierPersistentStore) ReadReplayGapHead() (*storage.ObservationInput, error) {
	if store, ok := s.PersistentStore.(interface {
		ReadReplayGapHead() (*storage.ObservationInput, error)
	}); ok {
		return store.ReadReplayGapHead()
	}
	return nil, nil
}

func (s *frontierPersistentStore) DiscardSuffixRun(pending bool) error {
	if store, ok := s.PersistentStore.(interface{ DiscardSuffixRun(bool) error }); ok {
		return store.DiscardSuffixRun(pending)
	}
	return nil
}

func (s *frontierPersistentStore) MarkFrozenTail(tail storage.UnverifiedReplay) error {
	if store, ok := s.PersistentStore.(interface {
		MarkFrozenTail(storage.UnverifiedReplay) error
	}); ok {
		return s.fault(store.MarkFrozenTail(tail))
	}
	return errors.New("the persistent store keeps no replay record")
}

func (s *frontierPersistentStore) FrozenTails() ([]storage.UnverifiedReplay, error) {
	if store, ok := s.PersistentStore.(interface {
		FrozenTails() ([]storage.UnverifiedReplay, error)
	}); ok {
		return store.FrozenTails()
	}
	return nil, nil
}

func (s *frontierPersistentStore) ReplayLegacy() bool {
	if store, ok := s.PersistentStore.(interface{ ReplayLegacy() bool }); ok {
		return store.ReplayLegacy()
	}
	return false
}
