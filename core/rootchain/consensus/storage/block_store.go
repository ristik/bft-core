package storage

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"

	"github.com/unicitynetwork/bft-core/core/epoch/format"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootrecords"
	"github.com/unicitynetwork/bft-core/monitoring"
	"github.com/unicitynetwork/bft-go-base/types"
	basetypes "github.com/unicitynetwork/bft-go-base/types"
)

type (
	BlockStore struct {
		hash crypto.Hash // hash algorithm
		// treeRef is the block tree. An epoch install (InstallEpochAnchor) replaces it while an in-process epoch switch (#1086) runs
		// with the operator and records readers live, so it is read through tree().
		treeRef       atomic.Pointer[BlockTree]
		observed      atomic.Pointer[basetypes.PartitionShardID] // the EVM shard whose certified blocks the durable observation queue records (SetObservedShard)
		storage       PersistentStore
		orchestration Orchestration
		profile       uint64
		genesis       GenesisPins
		handoffAuth   handoffAuthority
		controlMu     sync.RWMutex // protects reads and updates of pos and the published handoff authority
		offered       Witnesses
		proposed      Witnesses
		offerSize     int
		pos           *PosServices  // the P85 control executor's collaborators; nil refuses every control
		prefixSource  RecordFetcher // where a checkpoint's missing source-log prefix is fetched from
		lock          sync.RWMutex
		rootID        atomic.Pointer[committedRootID]    // the identity of the last committed root block read, computed once per root
		recordDutyTip atomic.Pointer[rootrecords.Record] // last verified link of this store's append-only record log
		leaders       LeaderInputs                       // the epoch policy and committee the leader-state leaf is derived from (#886)
		log           *slog.Logger
		lockRound     func() (uint64, error)
		notCommitted  uint64       // the round of the last certificate noteNotCommitted reported
		utbBinding    UTBBinding   // nil unless the deployment has a UTB epoch; checked before a certificate is applied
		utbRetain     UTBRetention // likewise; makes the endorsed entry durable before the certificate is applied
		// successorRequests judges the successor's request authority at H (SetSuccessorRequestHistory); without it a root of protocol
		// revision 4 refuses every H
		successorRequests atomic.Pointer[successorRequestsRef]
		// the attempt whose lapse was last reported (reported once)
		lapseLogged                          bool
		lapseLoggedEpoch, lapseLoggedAttempt uint64
		onCommit                             func([]*ExecutedBlock) // the commit observer (SetCommitObserver)
		onExecuted                           func(*ExecutedBlock)   // the execution observer (SetExecutionObserver)
	}

	PersistentStore interface {
		LoadBlocks() ([]*ExecutedBlock, error)
		WriteBlock(block *ExecutedBlock, root bool) error
		// WriteRootReplay writes a root block and, in the same transaction, the replay position installing it implies: below is the round the
		// store stood at, so a head reached over rounds the store never executed can never be durable without that fact. A failure writes
		// neither, which is why callers fail closed instead of remembering the gap elsewhere.
		WriteRootReplay(block *ExecutedBlock, below uint64) error

		WriteVote(vote any) error
		ReadLastVote() (msg any, err error)

		WriteTC(tc *rctypes.TimeoutCert) error
		ReadLastTC() (*rctypes.TimeoutCert, error)
	}

	Orchestration interface {
		NetworkID() types.NetworkID
		ShardConfig(partition types.PartitionID, shard types.ShardID, rootRound uint64) (*types.PartitionDescriptionRecord, error)
		ShardConfigs(rootRound uint64) (map[types.PartitionShardID]*types.PartitionDescriptionRecord, error)
		// ConfigHistory is required, not optional: the applied configuration a real switch leaves is validated against it, so an
		// orchestration without a history fails to compile instead of silently skipping the check.
		ConfigHistory
	}
)

// New starts a store using the genesis pins resolved during configuration.
func New(hashAlgo crypto.Hash, db PersistentStore, orchestration Orchestration, log *slog.Logger, genesis GenesisPins, networkProfile ...uint64) (*BlockStore, error) {
	if db == nil {
		return nil, errors.New("storage is nil")
	}

	profile, err := profileVersion(networkProfile)
	if err != nil {
		return nil, err
	}
	if err := pinProfile(db, profile); err != nil {
		return nil, err
	}
	if err := repairCommittedAssignment(db, orchestration, hashAlgo, profile); err != nil {
		return nil, fmt.Errorf("reconciling committed EVM assignment: %w", err)
	}
	blTree, err := NewBlockTree(db, orchestration, genesis, profile)
	if err != nil {
		return nil, fmt.Errorf("initializing block tree: %w", err)
	}
	blTree.log = log
	return withTree(&BlockStore{
		hash:          hashAlgo,
		storage:       db,
		orchestration: orchestration,
		profile:       profile,
		genesis:       genesis.Clone(),
		log:           log,
	}, blTree), nil
}

// ErrRefusedBeforeWrite marks a recovery state that NewFromState or NewFromAnchorState refused before writing anything: the store is as it
// was, so the caller has nothing to be uncertain about. The wrapped error and its message are unchanged.
var ErrRefusedBeforeWrite = errors.New("recovery state refused before any write")

type refusedBeforeWrite struct{ err error }

func (e refusedBeforeWrite) Error() string      { return e.err.Error() }
func (e refusedBeforeWrite) Unwrap() error      { return e.err }
func (refusedBeforeWrite) Is(target error) bool { return target == ErrRefusedBeforeWrite }

// NewFromState installs the committed head of a peer's state message as the root of a new store. The head is validated completely before anything is
// written (newRootBlock with recovery set).
func NewFromState(hash crypto.Hash, block *abdrc.CommittedBlock, db PersistentStore, orchestration Orchestration, log *slog.Logger, genesis GenesisPins, networkProfile ...uint64) (*BlockStore, error) {
	return newFromHead(hash, block, db, orchestration, log, true, nil, genesis, 0, nil, networkProfile...)
}

// RecoverFromState installs the certified head on the existing database, preserving observation and record fetching.
func (x *BlockStore) RecoverFromState(block *abdrc.CommittedBlock) (*BlockStore, error) {
	return x.RecoverFromStateAt(block, 0)
}

// RecoverFromStateAt installs the certified head and, in one transaction with it, the fact that the store stood at below: a head above
// below+1 was reached over rounds this store never executed, and a restart must be able to see that. below zero says the caller is not
// replacing a position this store held (a genesis or handoff install), not that the head was executed in order.
func (x *BlockStore) RecoverFromStateAt(block *abdrc.CommittedBlock, below uint64) (*BlockStore, error) {
	store, err := newFromHead(x.hash, block, x.storage, x.orchestration, x.log, true, x.observed.Load(), x.genesis, below, nil, x.profile)
	if err != nil {
		return nil, err
	}
	store.prefixSource = x.recordFetcher()
	return store, nil
}

// NewFromCheckpoint installs a head that is authenticated by its own verification (a handoff checkpoint: the old committee's commit proof and the
// epoch genesis, which carry no QC of the checkpoint block itself) as the root of a new store. It is not for a state message of a peer: that is
// NewFromState, which also binds the head to its QCs and last responses.
func NewFromCheckpoint(hash crypto.Hash, block *abdrc.CommittedBlock, db PersistentStore, orchestration Orchestration, log *slog.Logger, genesis GenesisPins, networkProfile ...uint64) (*BlockStore, error) {
	return newFromHead(hash, block, db, orchestration, log, false, nil, genesis, 0, nil, networkProfile...)
}

func newFromHead(hash crypto.Hash, block *abdrc.CommittedBlock, db PersistentStore, orchestration Orchestration, log *slog.Logger, recovery bool, observed *basetypes.PartitionShardID, genesis GenesisPins, below uint64, companion []byte, networkProfile ...uint64) (*BlockStore, error) {
	if db == nil {
		return nil, refusedBeforeWrite{errors.New("storage is nil")}
	}

	profile, err := profileVersion(networkProfile)
	if err != nil {
		return nil, refusedBeforeWrite{err}
	}
	if err := pinProfile(db, profile); err != nil {
		return nil, refusedBeforeWrite{err}
	}
	// the trusted genesis matters to a genesis head only (validateGenesisHead)
	var local *ExecutedBlock
	if recovery && block != nil && block.Block != nil && block.Block.Round == rctypes.GenesisRootRound {
		if local, err = trustedGenesis(db, hash, orchestration, genesis, profile); err != nil {
			return nil, refusedBeforeWrite{err}
		}
	}
	rootNode, err := newRootBlock(block, hash, orchestration, local, recovery, profile)
	if err != nil {
		// Nothing has been written: the first write is NewBlockTreeWithRootBlock below.
		return nil, refusedBeforeWrite{fmt.Errorf("failed to create new root node: %w", err)}
	}

	var obs []ObservationInput
	if rootNode.GetRound() != rctypes.GenesisRootRound && !isEpochAnchorRoot(rootNode) {
		obs = observationsOf([]*ExecutedBlock{rootNode}, observed)
	}
	if len(companion) != 0 {
		rootNode.witnesses = Witnesses{sha256.Sum256(companion): companion}
		defer func() { rootNode.witnesses = nil }()
	}
	blTree, err := newBlockTreeFromHead(rootNode, db, obs, below, log)
	if err != nil {
		return nil, fmt.Errorf("creating block tree from recovery: %w", err)
	}
	store := withTree(&BlockStore{
		hash:          hash,
		storage:       db,
		orchestration: orchestration,
		profile:       profile,
		genesis:       genesis.Clone(),
		log:           log,
	}, blTree)
	store.observed.Store(observed)
	return store, nil
}

func newBlockTreeFromHead(root *ExecutedBlock, db PersistentStore, obs []ObservationInput, below uint64, log *slog.Logger) (*BlockTree, error) {
	// Only the carrier can supply the canonical checkpoint. Later heads have
	// pruned it, and the next commit would skip capture for an already committed record.
	var epoch uint64
	var checkpoint []byte
	if c := root.ShardState.Control; c != nil && root.GetRound() == c.OrderedRound {
		preparer := BlockTree{blocksDB: db, log: log}
		var err error
		epoch, checkpoint, err = preparer.prepareHandoffCheckpoint(nil, root)
		if err != nil {
			return nil, fmt.Errorf("preparing the handoff checkpoint of the recovered head: %w", err)
		}
	}
	if committer, ok := db.(HandoffReplayCommitter); ok && checkpoint != nil {
		if err := committer.CommitBlockReplayWithHandoffCheckpoint(root, below, obs, checkpoint); err != nil {
			return nil, err
		}
		tree := newBlockTree(root, db)
		tree.log = log
		return tree, nil
	}
	tree, err := newBlockTreeWithRootBlockAt(root, db, obs, below)
	if err != nil {
		return nil, err
	}
	tree.log = log
	if checkpoint != nil {
		if err := db.(handoffCheckpointStore).StoreHandoffCheckpoint(epoch, checkpoint); err != nil {
			return nil, fmt.Errorf("capturing the handoff checkpoint of the recovered head: %w", err)
		}
	}
	return tree, nil
}

/*
ProcessTc persists the timeout certificate.

NB! The proposal/block of the TC round (if there is one) stays in the tree: the round might
still get QC too (of the votes sent before the timeout) and then the chain continues from it.
If it doesn't the block is pruned when a block of some other branch gets committed.
*/
func (x *BlockStore) ProcessTc(tc *rctypes.TimeoutCert) error {
	if tc == nil {
		return fmt.Errorf("error tc is nil")
	}
	// Every timeout message carries the previous round's TC, so a node sees each TC about n times: only the first one for its round is written. A synced
	// commit per message took about 40% of an unknown-leader round on a shared disk (#886). The stored TC is read, not remembered: other paths delete it, and a
	// failed write leaves it older, so the next copy writes. A store that cannot be read is written to, as before.
	if last, ok, err := x.lastTCRound(); err == nil && ok && last >= tc.GetRound() {
		return nil
	}
	// persist last known TC
	if err := x.storage.WriteTC(tc); err != nil {
		return fmt.Errorf("TC write failed: %w", err)
	}
	return nil
}

// LastTCRounder is a store that tells the round of its stored TC without decoding the certificate each time (BoltDB). A store proxy
// forwards it, or ProcessTc decodes the stored TC for every timeout message again.
type LastTCRounder interface {
	LastTCRound() (round uint64, ok bool, err error)
}

// lastTCRound is the round of the stored TC; ok is false when no TC is stored.
func (x *BlockStore) lastTCRound() (uint64, bool, error) {
	if s, is := x.storage.(LastTCRounder); is {
		return s.LastTCRound()
	}
	last, err := x.storage.ReadLastTC()
	if err != nil || last == nil {
		return 0, false, err
	}
	return last.GetRound(), true, nil
}

// ClosureControls are the CloseLiability controls a block proposed at round on the parent round's state must carry: one for every epoch
// whose closure is outstanding after that block's own ordinary-round effect, oldest first. A chain without the closure duty needs none.
func (x *BlockStore) ClosureControls(parentRound, epoch, round uint64) ([]rctypes.PosControl, error) {
	svc := x.PosServices()
	if x.profile != ProfileHandoff {
		return nil, nil
	}
	parent, err := x.tree().FindBlock(parentRound)
	if !svc.mandatory() {
		// the duty is always on in VR mode (design section 5.6); a P85 chain without a closure authority has none
		if err != nil || parent.ShardState.Control == nil || len(parent.ShardState.Control.VR) == 0 {
			return nil, nil
		}
	} else if err != nil {
		return nil, err
	}
	pos, err := loadPos(parent.ShardState.Control)
	if err != nil || !pos.on {
		return nil, err
	}
	next, err := pos.state.Block(epoch, round)
	if err != nil {
		return nil, errors.Join(ErrPosSource, err)
	}
	if len(next.Awaiting) == 0 {
		return nil, nil
	}
	if svc == nil || svc.Proposer == nil {
		return nil, fmt.Errorf("%w: no proposer to build the closure of epoch %d", ErrWitnessUnavailable, next.Awaiting[0].Epoch)
	}
	controls := make([]rctypes.PosControl, 0, len(next.Awaiting))
	for _, a := range next.Awaiting {
		c, witness, err := svc.Proposer.Closure(a.Epoch, epoch, round)
		if err != nil {
			return nil, errors.Join(ErrWitnessUnavailable, err)
		}
		// the proposer retains the witness before it proposes: its own validation of the block reads it back by hash
		if err := x.OfferWitness(witness); err != nil {
			return nil, err
		}
		controls = append(controls, c)
	}
	return controls, nil
}

// RetirementParent is the EVM tuple a Retirement in the block proposed at round, on the block of parentRound, must name. It is derived by the
// two steps the executor takes for an ordinary child (extendWithAuthority): the state the child's certifications start from
// (nextBlockSwitching, which carries a shard's record over and applies a configuration switch), then certifiedEVM. It reports false when no
// Retirement can be ordered in that child: the chain has no P85 state, the parent has no usable EVM record, a handoff is in flight, the
// parent is an epoch anchor or a frozen suffix (the paths the executor treats otherwise). The tuple is only a proposal: the leader
// trial-executes the whole block, so a disagreement costs a Retirement, never a block. A child that certifies a newer EVM block does not
// change the tuple of its own Retirement.
func (x *BlockStore) RetirementParent(parentRound, round uint64) (EVMParent, bool, error) {
	parent, err := x.tree().FindBlock(parentRound)
	if err != nil {
		return EVMParent{}, false, err
	}
	pos, err := loadPos(parent.ShardState.Control)
	if err != nil || !pos.on || isEpochAnchorRoot(parent) {
		return EVMParent{}, false, err
	}
	if c := parent.ShardState.Control; c != nil && c.Phase == "committed" || handoffInFlight(pos, parent.ShardState.Control) {
		return EVMParent{}, false, nil
	}
	confs, err := x.orchestration.ShardConfigs(round)
	if err != nil {
		return EVMParent{}, false, err
	}
	start, _, err := parent.ShardState.nextBlockSwitching(confs, x.hash, x.orchestration)
	if err != nil {
		return EVMParent{}, false, err
	}
	root, block, ok := certifiedEVM(start, confs)
	if !ok {
		return EVMParent{}, false, nil
	}
	out := EVMParent{StateRoot: root}
	copy(out.BlockHash[:], block)
	return out, true, nil
}

// RejectionParent is what a RejectResult in the block proposed at round, on the block of parentRound, must name. It mirrors the executor's
// selection of P exactly as RetirementParent does, but judges the control state by the rejection's own rule: idle, aborted, or a Prepare dead
// after its lapse and cooldown at round (RetirementParent refuses every stored prepared state). It reports false where no rejection can be
// ordered: no P85 state, an epoch anchor, a pending acknowledgement, a frozen tracker, a live handoff, no usable EVM record. The context is
// only a proposal: the leader trial-executes the whole block and every voter applies the full rule.
func (x *BlockStore) RejectionParent(parentRound, round uint64) (RejectionContext, bool, error) {
	parent, err := x.tree().FindBlock(parentRound)
	if err != nil {
		return RejectionContext{}, false, err
	}
	pos, err := loadPos(parent.ShardState.Control)
	if err != nil || !pos.on || isEpochAnchorRoot(parent) || parent.ShardState.Control == nil {
		return RejectionContext{}, false, err
	}
	if len(pos.state.Pending) > 0 || pos.state.Frozen {
		return RejectionContext{}, false, nil
	}
	control := parent.ShardState.Control
	next, err := rejectNext(control, x.PrepareMoment(control, round, parent.BlockData.Timestamp))
	if err != nil {
		return RejectionContext{}, false, nil
	}
	confs, err := x.orchestration.ShardConfigs(round)
	if err != nil {
		return RejectionContext{}, false, err
	}
	start, _, err := parent.ShardState.nextBlockSwitching(confs, x.hash, x.orchestration)
	if err != nil {
		return RejectionContext{}, false, err
	}
	root, block, ok := certifiedEVM(start, confs)
	if !ok {
		return RejectionContext{}, false, nil
	}
	out := RejectionContext{Parent: EVMParent{StateRoot: root}, Attempt: next}
	copy(out.Parent.BlockHash[:], block)
	copy(out.Predecessor[:], control.PredecessorBodyID)
	return out, true, nil
}

// RejectionResolved reports whether the branch ending at parentRound has resolved the election result (closed or acknowledged it).
func (x *BlockStore) RejectionResolved(parentRound uint64, resultID [32]byte) bool {
	parent, err := x.tree().FindBlock(parentRound)
	return err == nil && resolvedIn(parent, resultID)
}

// RejectionCommitted reports whether the committed root has resolved the election result.
func (x *BlockStore) RejectionCommitted(resultID [32]byte) bool {
	return resolvedIn(x.tree().Root(), resultID)
}

func resolvedIn(b *ExecutedBlock, resultID [32]byte) bool {
	if b == nil {
		return false
	}
	pos, err := loadPos(b.ShardState.Control)
	return err == nil && pos.on && pos.state.IsResolved(resultID)
}

// RetirementOrdered reports whether the branch ending at parentRound has ordered a Retirement of the generation.
func (x *BlockStore) RetirementOrdered(parentRound, id, generation uint64) bool {
	parent, err := x.tree().FindBlock(parentRound)
	if err != nil {
		return false
	}
	return retirementIn(parent, id, generation)
}

// RetirementCommitted reports whether the committed root has ordered a Retirement of the generation.
func (x *BlockStore) RetirementCommitted(id, generation uint64) bool {
	return retirementIn(x.tree().Root(), id, generation)
}

func retirementIn(b *ExecutedBlock, id, generation uint64) bool {
	if b == nil {
		return false
	}
	pos, err := loadPos(b.ShardState.Control)
	if err != nil || !pos.on {
		return false
	}
	if len(b.ShardState.Control.VR) != 0 {
		_, ok := pos.state.IsHolderRetired(0, id, generation)
		return ok
	}
	_, ok := pos.state.IsRetired(id, generation)
	return ok
}

// StoreWitness retains control witness bytes under their SHA-256.
func (x *BlockStore) StoreWitness(data []byte) error {
	store, ok := x.storage.(WitnessStore)
	if !ok {
		return ErrNoWitnessStore
	}
	return store.StoreWitness(sha256.Sum256(data), data)
}

// Witness is the WitnessSource of the retained control witnesses.
func (x *BlockStore) Witness(hash [32]byte) ([]byte, error) {
	if data := x.OfferedWitness(hash); data != nil {
		return data, nil
	}
	store, ok := x.storage.(WitnessStore)
	if !ok {
		return nil, ErrNoWitnessStore
	}
	data, err := store.Witness(hash)
	if err == nil && data == nil {
		return nil, ErrWitnessUnavailable
	}
	return data, err
}

// TrialExecute executes a proposed block on its parent's state exactly as Add would and discards the result: a leader uses it to learn
// whether an optional control it would include makes the block invalid before it signs the proposal. Nothing is stored. The parent
// block is only read: extendWithAuthority builds the child on a copy of the parent's state, which Add relies on for forks as well.
func (x *BlockStore) TrialExecute(block *rctypes.BlockData, verifier IRChangeReqVerifier) error {
	parent, err := x.tree().FindBlock(block.GetParentRound())
	if err != nil {
		return fmt.Errorf("trial: parent round %d: %w", block.GetParentRound(), err)
	}
	svc := x.PosServices()
	_, err = parent.extendWithAuthority(block, verifier, x.orchestration, x.hash, x.log, x.handoffAuth, x, svc, x.leaders)
	return err
}

// VRCandidateCheck is ExecutedBlock.VRCandidateCheck over the block of parentRound with this store's orchestration and handoff authority:
// item (5) of the candidate a Prepare at round would freeze the EVM for (#1306). Nothing is stored.
func (x *BlockStore) VRCandidateCheck(parentRound, round uint64, candidate []byte, body q3format.BodyV3, attempt uint64, predecessor []byte) error {
	parent, err := x.tree().FindBlock(parentRound)
	if err != nil {
		return errors.Join(ErrVRUnavailable, err)
	}
	return parent.VRCandidateCheck(x.orchestration, x.handoffAuth, round, candidate, body, attempt, predecessor)
}

// ControlCut is the retained control cut of the committed root block of the round: its control state and the path of its leaf in that
// block's unicity tree.
func (x *BlockStore) ControlCut(key CutKey) (ControlCut, error) {
	return x.tree().ControlCut(key)
}

// RecordCount is the number of records of the retained source log (the records the committed root chain has projected); false without a record store.
func (x *BlockStore) RecordCount() (uint64, bool) {
	store, ok := x.storage.(RecordStore)
	if !ok {
		return 0, false
	}
	n, err := store.RecordCount()
	return n, err == nil
}

// Records returns up to max records of the retained source log from the index.
func (x *BlockStore) Records(from uint64, max int) ([]rootrecords.Record, error) {
	store, ok := x.storage.(RecordStore)
	if !ok {
		return nil, ErrNoRecordStore
	}
	return store.Records(from, max)
}

// HasWitness reports whether the witness with this hash is retained.
func (x *BlockStore) HasWitness(hash [32]byte) bool {
	if x.OfferedWitness(hash) != nil {
		return true
	}
	store, ok := x.storage.(WitnessStore)
	if !ok {
		return false
	}
	has, err := store.HasWitness(hash)
	return err == nil && has
}

// HasCheckpointWitness checks the store that will survive the replacement
// of this BlockStore and the eventual pruning of the vote rows.
func (x *BlockStore) HasCheckpointWitness(hash [32]byte) bool {
	if db, ok := x.storage.(interface {
		HasReplicaWitness([32]byte) (bool, error)
	}); ok {
		has, err := db.HasReplicaWitness(hash)
		return err == nil && has
	}
	db, ok := x.storage.(WitnessStore)
	if !ok {
		return false
	}
	has, err := db.HasWitness(hash)
	return err == nil && has
}

// PosServices returns the installed control collaborators, nil when there are none. A store built by recovery inherits them from the one
// it replaces.
func (x *BlockStore) PosServices() *PosServices {
	x.controlMu.RLock()
	defer x.controlMu.RUnlock()
	return x.pos
}

// SetPosServices installs the collaborators the P85 control executor verifies controls with. It must be set before the store executes a
// block that carries a control.
func (x *BlockStore) SetPosServices(s *PosServices) {
	x.controlMu.Lock()
	defer x.controlMu.Unlock()
	x.pos = s
}

// SetLeaderInputs installs what the executor reads about an epoch's leader policy and committee. It must be set before the store executes a
// block of an epoch with the policy; a replacement store of a recovery gets it like the other collaborators.
func (x *BlockStore) SetLeaderInputs(l LeaderInputs) {
	x.lock.Lock()
	defer x.lock.Unlock()
	x.leaders = l
}

// LeaderInputs returns what SetLeaderInputs installed.
func (x *BlockStore) LeaderInputs() LeaderInputs {
	x.lock.RLock()
	defer x.lock.RUnlock()
	return x.leaders
}

// LeaderHead is the committed head a leader lookup reads: its round, ring and whether its control state is terminal, so no further sample
// can exist in its epoch.
func (x *BlockStore) LeaderHead() (round uint64, state *rctypes.LeaderState, sealed bool) {
	root := x.tree().Root()
	return root.GetRound(), root.ShardState.Leader, root.ShardState.Control != nil && root.ShardState.Control.Phase == "committed"
}

// tree is the current block tree.
func (x *BlockStore) tree() *BlockTree { return x.treeRef.Load() }

// withTree sets the store's block tree.
func withTree(x *BlockStore, t *BlockTree) *BlockStore {
	t.observed = &x.observed
	x.treeRef.Store(t)
	return x
}

// SetLockRound installs the reader of the persisted voting lock: no commit by a lower certificate removes the block of the lock.
func (x *BlockStore) SetLockRound(f func() (uint64, error)) { x.lockRound = f }

func (x *BlockStore) GetDB() PersistentStore {
	return x.storage
}

func (x *BlockStore) ProcessQc(qc *rctypes.QuorumCert) ([]*certification.CertificationResponse, error) {
	if qc == nil {
		return nil, fmt.Errorf("qc is nil")
	}
	// A QC at or below the high QC is stale, unless the block it certifies is still retained: a higher QC is no proof
	// that this retained block is the one the QC certifies (a recovered uncertified leaf of another branch can differ
	// in timestamp, epoch or parent). The retained block is checked with the shared predicate before the stale-QC
	// short circuit, so that a stale QC cannot authorize anything built on a mismatching block. A QC of pruned history
	// (no retained block) stays a no-op.
	if qc.VoteInfo != nil {
		if b, err := x.tree().FindBlock(qc.GetRound()); err == nil {
			if err = CheckQcOfBlock(qc, b); err != nil {
				return nil, fmt.Errorf("qc does not certify the local block of round %d: %w", qc.GetRound(), err)
			}
		}
	}
	if x.GetHighQc().GetRound() < qc.GetRound() {
		return x.applyQc(qc)
	}
	// A certificate at or below the high QC is skipped, unless it commits a block that is not committed yet: after a timeout it can reach us
	// later than the certificate of a higher round. What cannot be committed is skipped as well: it is no reason for a recovery.
	if _, err := x.tree().FindBlock(qc.GetRound()); err != nil || qc.GetCommitRound() <= x.CommittedRound() {
		return nil, nil
	}
	var lock uint64
	var err error
	if x.lockRound != nil {
		lock, err = x.lockRound()
	}
	if err == nil {
		err = x.tree().checkLowerCommit(qc, lock)
	}
	if err != nil {
		x.noteNotCommitted(qc, err)
		return nil, nil
	}
	ucs, err := x.applyQc(qc)
	if err != nil { // no recovery: skipped lower certificates are nothing new, and a fault that lasts fails the next normal commit, which asks for one
		x.noteNotCommitted(qc, err)
		return nil, nil
	}
	return ucs, nil
}

// noteNotCommitted reports a certificate whose commit this root does not make, once for all the messages that carry it.
func (x *BlockStore) noteNotCommitted(qc *rctypes.QuorumCert, err error) {
	if qc.GetRound() > x.notCommitted {
		x.notCommitted = qc.GetRound()
		x.log.Error("a certificate commits a block, but this root does not commit it", "round", qc.GetRound(), "commits", qc.GetCommitRound(), "error", err)
	}
}

// applyQc stores the certificate and makes the commit it shows.
func (x *BlockStore) applyQc(qc *rctypes.QuorumCert) ([]*certification.CertificationResponse, error) {
	// the execution context decides whether, and which, endorsement a certificate must carry: before anything is inserted, committed or published
	alreadyCommitted := false
	if x.utbBinding != nil {
		if err := x.utbBinding(qc); errors.Is(err, ErrUTBAlreadyCommitted) {
			// a QC that commits a round the tree has pruned, as recovery replays one: nothing to bind or to retain (it was when it committed), and the
			// commit below refuses it as it always did
			alreadyCommitted = true
		} else if err != nil {
			return nil, err
		}
	}
	// the finalized entry survives before the certificate is inserted, so before any commit, certificate or installation it enables is visible; a
	// failure leaves the certificate unapplied (a retry is not mistaken for a stale certificate)
	if x.utbRetain != nil && qc.UTB != nil && !alreadyCommitted {
		if err := x.utbRetain(qc); err != nil {
			return nil, fmt.Errorf("%w: round %d: %w", ErrUTBRetention, qc.GetRound(), err)
		}
	}
	// add Qc to block tree
	if err := x.tree().InsertQc(qc); err != nil {
		return nil, fmt.Errorf("failed to insert QC into block tree: %w", err)
	}
	// If the QC does not serve as commit QC, then we are done.
	// Non-commit QC has LedgerCommitInfo.RootChainRoundNumber == 0. It used to be LedgerCommitInfo.Hash == nil,
	// but now this is a committable value for new shards that have not yet agreed on the genesis state.
	if qc.LedgerCommitInfo.RootChainRoundNumber == 0 || qc.GetRound() == rctypes.GenesisRootRound {
		// NB! exception, no commit for genesis round
		return nil, nil
	}
	// If the QC commits a state committed block becomes the new root
	committed := x.tree().CommitPath(qc)
	ucs, err := x.tree().commit(qc, derivedRules(x.handoffAuth), x.log)
	if err != nil {
		return nil, fmt.Errorf("committing new root block: %w", err)
	}
	x.logHandoffOutcome(x.tree().Root())
	x.logCommittedRejections(committed)
	x.lock.RLock()
	observe := x.onCommit
	x.lock.RUnlock()
	if observe != nil && len(committed) > 0 {
		observe(committed)
	}
	return ucs, nil
}

// SetExecutionObserver installs a function every added (executed, not yet committed) block is handed to: the VR handoff prefetches VR's
// output at the EVM state such a block certifies, which its child's HandoffView is judged over (VT-05b). It must not block.
func (x *BlockStore) SetExecutionObserver(f func(*ExecutedBlock)) {
	x.lock.Lock()
	defer x.lock.Unlock()
	x.onExecuted = f
}

// SetCommitObserver installs a function every commit calls with the blocks it committed, oldest first (the validator-registry source
// observer, VT-05b). It is called on the consensus loop and must not block.
func (x *BlockStore) SetCommitObserver(f func([]*ExecutedBlock)) {
	x.lock.Lock()
	defer x.lock.Unlock()
	x.onCommit = f
}

// CopyObserversFrom preserves the active observation source and callbacks when a
// recovering manager replaces its store.
func (x *BlockStore) CopyObserversFrom(previous *BlockStore) {
	previous.lock.RLock()
	executed, committed := previous.onExecuted, previous.onCommit
	observed := previous.observed.Load()
	previous.lock.RUnlock()
	x.lock.Lock()
	defer x.lock.Unlock()
	x.onExecuted, x.onCommit = executed, committed
	x.observed.Store(observed)
}

// logHandoffOutcome reports the terminal outcomes of a handoff attempt when the committed root passes them: the committed or aborted
// record, and the lapse of a Prepare (reported once per attempt).
func (x *BlockStore) logHandoffOutcome(root *ExecutedBlock) {
	if x.profile != ProfileHandoff || x.log == nil || root == nil {
		return
	}
	if control := root.ShardState.Control; control != nil && root.GetRound() == control.OrderedRound &&
		(control.Phase == "committed" || control.Phase == "aborted") {
		x.log.Info("root handoff outcome", "phase", control.Phase, "attempt", control.Attempt,
			"rootEpoch", control.Epoch, "rootRound", root.GetRound(), "outcome", HandoffTerminalOutcome(control),
			"expiryRound", control.CommitExpiryRound, "protectedBlocks", control.ProtectedBlocks,
			monitoring.Event(monitoring.EvRootHandoffOutcome))
	}
	// A lapse is not an ordered record: it is the committed round passing the Prepare's window. Report it once per attempt so the
	// operator (and the lane) retries at once instead of waiting out its own timeout.
	if control := root.ShardState.Control; PrepareLapsed(control, x.PrepareMoment(control, root.GetRound(), root.BlockData.Timestamp)) &&
		!(x.lapseLogged && x.lapseLoggedEpoch == control.Epoch && x.lapseLoggedAttempt == control.Attempt) {
		x.lapseLogged, x.lapseLoggedEpoch, x.lapseLoggedAttempt = true, control.Epoch, control.Attempt
		x.log.Info("root handoff outcome", "phase", "lapsed", "attempt", control.Attempt,
			"rootEpoch", control.Epoch, "rootRound", root.GetRound(), "preparedRound", control.OrderedRound,
			"reason", "no Freeze within the endorsement window; the EVM certifies again and the next plan is attempt+1", monitoring.Event(monitoring.EvRootHandoffOutcome))
	}
}

// Add adds new round state to pipeline and returns the new state root hash a.k.a. execStateID
func (x *BlockStore) Add(block *rctypes.BlockData, verifier IRChangeReqVerifier) ([]byte, error) {
	return x.add(block, verifier, nil, nil, nil)
}

// AddTimed is Add that tells the caller when the block is written: writing is called before the write and the function it returns after it.
func (x *BlockStore) AddTimed(block *rctypes.BlockData, verifier IRChangeReqVerifier, writing func() func(), witnesses Witnesses) ([]byte, error) {
	return x.add(block, verifier, nil, writing, witnesses)
}

// AddReplay attaches a certificate already known when installing the
// block. The recovered head's commit QC is the new tree's high QC, so
// ProcessQc would treat it as stale when the child is later committed.
// The local high QC must likewise survive every intervening write.
func (x *BlockStore) AddReplay(block *rctypes.BlockData, verifier IRChangeReqVerifier, own *rctypes.QuorumCert, witnesses Witnesses) ([]byte, error) {
	cert := x.GetHighQc()
	if own != nil && own.GetRound() == block.GetRound() {
		cert = own
	}
	return x.add(block, verifier, cert, nil, witnesses)
}

func (x *BlockStore) add(block *rctypes.BlockData, verifier IRChangeReqVerifier, cert *rctypes.QuorumCert, writing func() func(), witnesses Witnesses) ([]byte, error) {
	if block == nil || block.Payload == nil {
		return nil, errors.New("missing block or payload")
	}
	if (x.profile == ProfileHandoff && (block.GetVersion() != rctypes.VersionHandoff || block.Payload.Version != rctypes.VersionHandoff)) ||
		(x.profile == ProfileLegacy && (block.GetVersion() != 1 || block.Payload.Version > 1 || len(block.Payload.HandoffRecords) != 0)) {
		return nil, ErrNetworkProfile
	}
	if x.profile == ProfileHandoff {
		for _, req := range block.Payload.Requests {
			if req == nil || rctypes.ReservedPartition(req.Partition) {
				return nil, rctypes.ErrControlPartition
			}
		}
	}
	// verify that block for the round does not exist yet
	// if block already exists, then check that it is the same block by comparing block hash
	if b, err := x.tree().FindBlock(block.GetRound()); err == nil && b != nil {
		b1h, err := b.BlockData.Hash(crypto.SHA256)
		if err != nil {
			return nil, fmt.Errorf("add block failed: cannot compute existing block's hash: %w", err)
		}
		b2h, err := block.Hash(crypto.SHA256)
		if err != nil {
			return nil, fmt.Errorf("add block failed: cannot compute block's hash %w", err)
		}
		// ignore if it is the same block, recovery may have added it when state was duplicated
		if bytes.Equal(b1h, b2h) {
			return b.RootHash, nil
		}
		return nil, fmt.Errorf("add block failed: different block for round %v is already in store", block.Round)
	}
	// block was not present, check parent block (QC round) is stored (if not node needs to recover)
	parentBlock, err := x.tree().FindBlock(block.GetParentRound())
	if err != nil {
		return nil, fmt.Errorf("add block failed: parent round %v not found, recover", block.Qc.VoteInfo.RoundNumber)
	}
	if err := checkProfile(x.profile, parentBlock.ShardState); err != nil {
		return nil, err
	}
	if x.profile == ProfileHandoff && block.Epoch != parentBlock.BlockData.Epoch {
		return nil, ErrNetworkProfile
	}
	if x.profile == ProfileHandoff && (block.Anchor != nil) != isEpochAnchorRoot(parentBlock) {
		return nil, ErrNetworkProfile
	}
	if !isEpochAnchorRoot(parentBlock) && parentBlock.ShardState.Control != nil && parentBlock.ShardState.Control.Phase == "committed" && !block.Payload.IsEmpty() {
		return nil, ErrHandoffSuffix
	}
	if x.profile == ProfileHandoff && len(block.Payload.HandoffRecords) > 0 {
		record, err := decodeOrderedRecord(block.Payload.HandoffRecords[0])
		if err != nil {
			return nil, err
		}
		// the handoff of a registry result is judged on the parent's state alone (registry_handoff.go), not on what this root has committed
		if record.Kind == "commit" && len(block.Payload.HandoffRecords) == 1 {
			control := parentBlock.ShardState.Control
			if control == nil || control.Phase != "endorsed" {
				return nil, ErrHandoffRecord
			}
			configs, err := x.orchestration.ShardConfigs(parentBlock.GetRound())
			if err != nil {
				return nil, err
			}
			key, err := frozenShard(parentBlock.ShardState, configs, control.FrozenParent)
			if err != nil {
				return nil, err
			}
			committed := x.tree().Root()
			if committed == nil || committed.ShardState.States[key] == nil || committed.ShardState.States[key].IR == nil ||
				!bytes.Equal(committed.ShardState.States[key].IR.BlockHash, control.FrozenParent) {
				return nil, ErrHandoffRecord
			}
		}
	}
	// Extend state from parent block
	svc, selected := x.blockServices(block, witnesses)
	exeBlock, err := parentBlock.extendWithAuthority(block, verifier, x.orchestration, x.hash, x.log, x.handoffAuth, x, svc, x.leaders)
	if err != nil {
		return nil, fmt.Errorf("error processing block round %v, %w", block.Round, err)
	}
	x.lock.RLock()
	executed := x.onExecuted
	x.lock.RUnlock()
	if executed != nil {
		executed(exeBlock)
	}
	if exeBlock.successorOutput != nil {
		// the output of H, staged under this branch's state root and promoted with the checkpoint once H is final
		if stager, ok := x.storage.(interface {
			StageHandoffOutput(uint64, []byte, []byte) error
		}); ok {
			if err := stager.StageHandoffOutput(exeBlock.BlockData.Epoch+1, exeBlock.RootHash, exeBlock.successorOutput); err != nil {
				return nil, err
			}
		}
	}
	if exeBlock.vrFrozen != nil {
		// the handoff of a registry result: the derived body, the merged readiness receipts and the v5 view of the candidate, as for a V3
		// companion, and the canonical v6 bytes the readiness signed
		quorum := derivedRules(x.handoffAuth)
		if quorum {
			if err := x.stageFreezeEvidence(exeBlock, exeBlock.vrFrozen.Receipts); err != nil {
				return nil, err
			}
		}
		if err := x.retainVRFreezeWithReceipts(block, exeBlock.vrFrozen, !quorum); err != nil {
			return nil, err
		}
	} else if x.profile == ProfileHandoff && len(block.Payload.HandoffRecords) == 2 &&
		exeBlock.ShardState.Control != nil && exeBlock.ShardState.Control.Phase == "endorsed" {
		record, decodeErr := decodeOrderedRecord(block.Payload.HandoffRecords[0])
		if decodeErr != nil || record.Kind != "freeze" {
			return nil, ErrHandoffRecord
		}
		companion, err := ParseFreezeCompanion(block.Payload.HandoffRecords[1])
		if err != nil {
			return nil, ErrHandoffRecord
		}
		if archive, ok := x.storage.(interface{ StoreHandoffBody([]byte, []byte) error }); ok {
			if err := archive.StoreHandoffBody(record.NextBodyID, companion.Body); err != nil {
				return nil, fmt.Errorf("retaining verified successor body: %w", err)
			}
		}
		if derivedRules(x.handoffAuth) {
			if err := x.stageFreezeEvidence(exeBlock, companion.Receipts); err != nil {
				return nil, err
			}
		} else if len(companion.Receipts) != 0 {
			archive, ok := x.storage.(interface{ StoreHandoffReceipts([]byte, []byte) error })
			if !ok {
				return nil, fmt.Errorf("%w: receipt retention unavailable", ErrHandoffRecord)
			}
			if err := archive.StoreHandoffReceipts(record.NextBodyID, companion.Receipts); err != nil {
				return nil, fmt.Errorf("retaining verified readiness receipts: %w", err)
			}
		}
		if len(companion.Preimage) != 0 {
			archive, ok := x.storage.(interface{ StoreHandoffCandidate([]byte, []byte) error })
			if !ok {
				return nil, fmt.Errorf("%w: candidate retention unavailable", ErrHandoffRecord)
			}
			if err := archive.StoreHandoffCandidate(record.NextBodyID, companion.Preimage); err != nil {
				return nil, fmt.Errorf("retaining verified assignment candidate: %w", err)
			}
		}
	}
	if cert != nil && cert.GetRound() == block.Round {
		if err := CheckQcOfBlock(cert, exeBlock); err != nil {
			return nil, fmt.Errorf("known certificate of replayed block: %w", err)
		}
		exeBlock.Qc = cert
	}
	// append new block
	if writing != nil {
		defer writing()()
	}
	exeBlock.witnesses = selected
	if err = x.tree().Add(exeBlock); err != nil {
		return nil, fmt.Errorf("adding block to the tree: %w", err)
	}
	return exeBlock.RootHash, nil
}

// CommittedRound is the round of the latest committed block: the root of the block tree.
func (x *BlockStore) CommittedRound() uint64 { return x.tree().Root().BlockData.Round }

func (x *BlockStore) CommittedPosition() (epoch, round uint64) {
	block := x.tree().Root().BlockData
	return block.Epoch, block.Round
}

// CommittedControl is a copy of the latest committed block's control state and that block's round (nil without one): a cheap read for a
// policy that only looks, such as the automatic exact recovery's poll. Its slices are shared with the committed block and must not be modified.
func (x *BlockStore) CommittedControl() (*handoffstate.ControlState, uint64) {
	return committedControl(x.tree().Root())
}

func committedControl(root *ExecutedBlock) (*handoffstate.ControlState, uint64) {
	if root.ShardState.Control == nil {
		return nil, root.BlockData.Round
	}
	c := *root.ShardState.Control
	return &c, root.BlockData.Round
}

// CommittedHandoffPosition reads the epoch and attempt from one committed control-state snapshot.
func (x *BlockStore) CommittedHandoffPosition() (epoch, attempt uint64, ok bool) {
	if control := x.tree().Root().ShardState.Control; control != nil {
		return control.Epoch, control.Attempt, true
	}
	return 0, 0, false
}

// RetainedQCs lists every certificate the store's block tree holds.
func (x *BlockStore) RetainedQCs() []*rctypes.QuorumCert { return x.tree().RetainedQCs() }

func (x *BlockStore) GetHighQc() *rctypes.QuorumCert {
	return x.tree().HighQc()
}

// SuffixParent reports whether an old-epoch proposal extends a branch that
// already contains a committed handoff record.
func (x *BlockStore) SuffixParent(parentRound, epoch uint64) (bool, error) {
	parent, err := x.tree().FindBlock(parentRound)
	if err != nil {
		return false, err
	}
	if err := checkProfile(x.profile, parent.ShardState); err != nil {
		return false, err
	}
	if x.profile == ProfileHandoff && epoch != parent.BlockData.Epoch {
		return false, ErrNetworkProfile
	}
	control := parent.ShardState.Control
	return control != nil && control.Phase == "committed", nil
}

// ReadFrontierStorageView returns an owned raw storage view for one shard.
// Callers that need consensus serialization must invoke it from the manager's
// serialized loop; this method does not provide freshness or authority.
func (x *BlockStore) ReadFrontierStorageView(partition types.PartitionID, shard types.ShardID) (*FrontierStorageView, error) {
	if x == nil || x.tree() == nil {
		return nil, errors.New("block store is unavailable")
	}
	return x.tree().ReadFrontierStorageView(partition, shard)
}

// ReadFrontierCutSnapshot returns owned raw data and freshly generated
// membership paths for the current committed root.
func (x *BlockStore) ReadFrontierCutSnapshot(partition types.PartitionID, shard types.ShardID) (*FrontierCutSnapshot, error) {
	if x == nil || x.tree() == nil {
		return nil, fmt.Errorf("block store is unavailable")
	}
	return x.tree().ReadFrontierCutSnapshot(partition, shard)
}

func (x *BlockStore) GetLastTC() (*rctypes.TimeoutCert, error) {
	return x.storage.ReadLastTC()
}

func (x *BlockStore) GetCertificate(id types.PartitionID, shard types.ShardID) (*certification.CertificationResponse, error) {
	x.lock.RLock()
	defer x.lock.RUnlock()

	committedBlock := x.tree().Root()
	key := types.PartitionShardID{PartitionID: id, ShardID: shard.Key()}
	if si, ok := committedBlock.ShardState.States[key]; ok {
		return si.LastCR, nil
	}
	return nil, fmt.Errorf("no certificate found for shard %s - %s", id, shard)
}

// ShardInfo is the shard's state in the committed root, with the reference its next request is collected against (committedShard). It is nil
// for a shard the root does not hold.
func (x *BlockStore) ShardInfo(partition types.PartitionID, shard types.ShardID) *ShardInfo {
	x.lock.RLock()
	defer x.lock.RUnlock()
	return x.tree().Root().committedShard(types.PartitionShardID{PartitionID: partition, ShardID: shard.Key()})
}

// ShardMembers lists the validators of all shards in the committed root; one that serves several shards appears several times.
func (x *BlockStore) ShardMembers() (nodeIDs []string) {
	x.lock.RLock()
	defer x.lock.RUnlock()
	for _, si := range x.tree().Root().ShardState.States {
		for id := range si.trustBase {
			nodeIDs = append(nodeIDs, id)
		}
	}
	return nodeIDs
}

// committedRootID is the block hash of one committed root block.
type committedRootID struct {
	block *ExecutedBlock
	id    []byte
}

// CommittedShardParent is the committed parent a shard's requests are collected against: the shard's state in the committed root
// block and that block's identity, both from ONE read of the root (#1032), so a commit between two reads can never pair the state of
// one block with the identity of another. The state carries the reference of committedShard. A shard the root does not hold is a nil state. The identity is computed once per root.
func (x *BlockStore) CommittedShardParent(partition types.PartitionID, shard types.ShardID) (*ShardInfo, []byte, error) {
	x.lock.RLock()
	defer x.lock.RUnlock()
	root := x.tree().Root()
	id, err := x.committedID(root)
	if err != nil {
		return nil, nil, err
	}
	return root.committedShard(types.PartitionShardID{PartitionID: partition, ShardID: shard.Key()}), id, nil
}

func (x *BlockStore) committedID(root *ExecutedBlock) ([]byte, error) {
	if c := x.rootID.Load(); c != nil && c.block == root {
		return bytes.Clone(c.id), nil
	}
	if root == nil || root.BlockData == nil {
		return nil, fmt.Errorf("no committed root block")
	}
	id, err := root.BlockData.Hash(crypto.SHA256)
	if err != nil {
		return nil, err
	}
	x.rootID.Store(&committedRootID{block: root, id: id})
	return bytes.Clone(id), nil
}

// GetState reads the live tree for recovery and consensus operations.
func (x *BlockStore) GetState() (*abdrc.StateMsg, error) {
	return x.tree().recoveryState()
}

// RecoveryAnswer is the state for a root that asks for it and has a certificate for the block of round.
func (x *BlockStore) RecoveryAnswer(round uint64) (*abdrc.StateMsg, error) {
	return x.tree().recoveryAnswer(round)
}

// GetStatusState reads the published state for operator status endpoints.
func (x *BlockStore) GetStatusState() (*abdrc.StateMsg, error) {
	return x.tree().CurrentState()
}

func (x *BlockStore) HandoffBody(id []byte) ([]byte, error) {
	archive, ok := x.storage.(interface{ HandoffBody([]byte) ([]byte, error) })
	if !ok {
		return nil, ErrHandoffRecord
	}
	return archive.HandoffBody(id)
}

// HandoffReceipts returns the retained readiness receipts of a V3 successor body, or nil.
func (x *BlockStore) HandoffReceipts(id []byte) ([]byte, error) {
	if derivedRules(x.handoffAuth) {
		archive, ok := x.storage.(interface {
			FinalizedFreeze([]byte) (*FreezeEvidence, error)
		})
		if !ok {
			return nil, ErrHandoffRecord
		}
		evidence, err := archive.FinalizedFreeze(id)
		if err != nil || evidence == nil {
			return nil, errors.Join(ErrHandoffRecord, err)
		}
		return evidence.Receipts, nil
	}
	archive, ok := x.storage.(interface{ HandoffReceipts([]byte) ([]byte, error) })
	if !ok {
		return nil, ErrHandoffRecord
	}
	return archive.HandoffReceipts(id)
}

// HandoffCandidate returns the retained H3 candidate preimage for a successor
// body, or nil for a root-only handoff.
func (x *BlockStore) HandoffCandidate(id []byte) ([]byte, error) {
	archive, ok := x.storage.(interface{ HandoffCandidate([]byte) ([]byte, error) })
	if !ok {
		// A store without candidate retention cannot have admitted an
		// assignment-bearing freeze, which is refused when it is added.
		return nil, nil
	}
	return archive.HandoffCandidate(id)
}

// HandoffVRCandidate returns the retained candidate v6 of a successor body (a VR handoff), or nil when none is retained. The block store
// is the candidate source of its own executor, so the activation boundary reads a VR handoff's root-side changes from it.
func (x *BlockStore) HandoffVRCandidate(id []byte) ([]byte, error) {
	archive, ok := x.storage.(vrCandidateSource)
	if !ok {
		return nil, nil
	}
	return archive.HandoffVRCandidate(id)
}

// HandoffCommittedPreimage is the committed candidate of a successor body in the form its body binds: the candidate v6 of a VR handoff,
// else the evmassign preimage, else nil (a root-only handoff). A reader that checks the candidate digest against the body takes this
// (and ResolveCommittedCandidate for the digest); a reader that decodes the evmassign candidate takes HandoffCandidate, the v5 view.
func (x *BlockStore) HandoffCommittedPreimage(id []byte) ([]byte, error) {
	return retainedCommittedPreimage(x, id)
}

// CommittedHandoff is the committed root's committed handoff record and the root's round (BlockTree.CommittedHandoff); ok is false
// outside the handoff profile.
func (x *BlockStore) CommittedHandoff() (handoffstate.OrderedHandoffRecord, uint64, bool) {
	if x.profile != ProfileHandoff {
		return handoffstate.OrderedHandoffRecord{}, 0, false
	}
	return x.tree().CommittedHandoff()
}

func (x *BlockStore) HandoffCheckpoint() (*abdrc.CommittedBlock, *types.UnicityTreeCertificate, handoffstate.OrderedHandoffRecord, error) {
	if x.profile != ProfileHandoff {
		return nil, nil, handoffstate.OrderedHandoffRecord{}, ErrNetworkProfile
	}
	return x.tree().HandoffCheckpoint()
}

func (x *BlockStore) CommittedFrozenParent(parent []byte) bool {
	if x.profile != ProfileHandoff {
		return false
	}
	root := x.tree().Root()
	configs, err := x.orchestration.ShardConfigs(root.GetRound())
	if err != nil {
		return false
	}
	_, err = frozenShard(root.ShardState, configs, parent)
	return err == nil
}

// FrozenShardAt is FrozenShardForBlock for the block built directly after round's block.
func (x *BlockStore) FrozenShardAt(round uint64) (types.PartitionShardID, bool, error) {
	return x.FrozenShardForBlock(round, round+1)
}

// FrozenShardForBlock is the shard a block of blockRound, built on parentRound's block, must not certify. The block round matters:
// a Prepare-time freeze lapses by round count and by the certified time of the parent.
func (x *BlockStore) FrozenShardForBlock(parentRound, blockRound uint64) (types.PartitionShardID, bool, error) {
	round := parentRound
	var zero types.PartitionShardID
	if x.profile != ProfileHandoff {
		return zero, false, nil
	}
	parent, err := x.tree().FindBlock(round)
	if err != nil {
		return zero, false, err
	}
	control := parent.ShardState.Control
	if control == nil || (control.Phase != "prepared" && control.Phase != "endorsed") {
		return zero, false, nil
	}
	configs, err := x.orchestration.ShardConfigs(parent.GetRound())
	if err != nil {
		return zero, false, err
	}
	now, err := prepareMoment(x.orchestration, control, blockRound, parent.BlockData.Timestamp)
	if err != nil {
		return zero, false, err
	}
	return frozenShardOf(parent.ShardState, configs, control, now)
}

// SwitchingShardsForBlock names the shards that a block of blockRound built on parentRound's block certifies again by itself: those whose
// configuration switches in it (the applied configuration of the parent's state is not the one in effect at blockRound; the shared plan of the
// executor, computed from the exact proposal parent, never from a mutable latest view), and in the first block of a root epoch every imported
// shard. A proposer excludes them, requests and timeouts alike, before it resolves any view or selects any payload; the executor refuses a
// block that carries one (ErrShardSwitching, ErrRequestBeforeActivation). A parent that is a committed handoff's terminal suffix executes
// nothing, so nothing switches.
func (x *BlockStore) SwitchingShardsForBlock(parentRound, blockRound uint64) (ShardSet, error) {
	parent, err := x.tree().FindBlock(parentRound)
	if err != nil {
		return nil, err
	}
	if c := parent.ShardState.Control; c != nil && c.Phase == "committed" && !isEpochAnchorRoot(parent) {
		return ShardSet{}, nil
	}
	configs, err := x.orchestration.ShardConfigs(blockRound)
	if err != nil {
		return nil, err
	}
	switching, err := switchingShards(parent.ShardState, configs, x.hash)
	if err != nil {
		return nil, err
	}
	if isEpochAnchorRoot(parent) {
		for key := range parent.ShardState.States {
			switching[key] = struct{}{}
		}
	}
	if isEpochAnchorRoot(parent) || parent.GetRound() == rctypes.GenesisRootRound {
		key, profile, err := qualityConfig(configs)
		if err != nil {
			return nil, err
		}
		if profile != 0 {
			switching[key] = struct{}{}
		}
	}
	return switching, nil
}

// switchingShards is the pure plan: the shards of state whose applied configuration hash is not their configuration's.
func switchingShards(state ShardStates, configs map[types.PartitionShardID]*types.PartitionDescriptionRecord, hashAlg crypto.Hash) (ShardSet, error) {
	out := ShardSet{}
	for key, conf := range configs {
		si := state.States[key]
		if si == nil || conf == nil || len(conf.Validators) == 0 {
			continue
		}
		h, err := conf.Hash(hashAlg)
		if err != nil {
			return nil, fmt.Errorf("hashing the configuration of shard %s: %w", key, err)
		}
		if !bytes.Equal(h, si.ShardConfHash) {
			out[key] = struct{}{}
		}
	}
	return out, nil
}

// CertifiedEVMShardAt selects the sole EVM shard with the verified parent at
// the given root round. Ambiguous or non-EVM matches fail closed.
func (x *BlockStore) CertifiedEVMShardAt(round uint64, frozenParent []byte) (types.PartitionShardID, error) {
	parent, err := x.tree().FindBlock(round)
	if err != nil {
		return types.PartitionShardID{}, err
	}
	configs, err := x.orchestration.ShardConfigs(round)
	if err != nil {
		return types.PartitionShardID{}, err
	}
	return frozenShard(parent.ShardState, configs, frozenParent)
}

/*
Block returns block for given round.
When store doesn't have block for the round it returns error.
*/
func (x *BlockStore) Block(round uint64) (*ExecutedBlock, error) {
	return x.tree().FindBlock(round)
}

// StoreLastVote stores last sent vote message by this node
func (x *BlockStore) StoreLastVote(vote any) error {
	return x.storage.WriteVote(vote)
}

// ReadLastVote returns last sent vote message by this node
func (x *BlockStore) ReadLastVote() (any, error) {
	return x.storage.ReadLastVote()
}

// NewGenesisBlock makes the root's genesis block from the resolved generation pins.
func NewGenesisBlock(networkID types.NetworkID, hashAlgo crypto.Hash, pins GenesisPins, networkProfile ...uint64) (*ExecutedBlock, error) {
	profile, err := profileVersion(networkProfile)
	if err != nil {
		return nil, err
	}
	if pins.Registry != nil && profile != ProfileHandoff {
		return nil, fmt.Errorf("%w: a validator-registry genesis needs the handoff profile", ErrNetworkProfile)
	}
	genesisBlock := &rctypes.BlockData{
		Version:   1,
		Author:    "genesis",
		Round:     rctypes.GenesisRootRound,
		Epoch:     rctypes.GenesisRootEpoch,
		Timestamp: types.GenesisTime,
		Payload:   &rctypes.Payload{},
		Qc:        nil, // no parent block -> no parent QC
	}
	if profile == ProfileHandoff {
		genesisBlock.Version = rctypes.VersionHandoff
		genesisBlock.Payload.Version = rctypes.VersionHandoff
	}

	// Info about the round that commits the genesis block.
	// GenesisRootRound "produced" the genesis block and also commits it.
	commitRoundInfo := &rctypes.RoundInfo{
		Version:           1,
		RoundNumber:       genesisBlock.Round,
		Epoch:             genesisBlock.Epoch,
		Timestamp:         genesisBlock.Timestamp,
		ParentRoundNumber: 0,   // no parent block
		CurrentRootHash:   nil, // no shards -> Unicity Tree root hash is nil
	}
	var state ShardStates
	if profile == ProfileHandoff {
		state = ShardStates{States: map[types.PartitionShardID]*ShardInfo{}, Changed: ShardSet{}}
		state.Control = initialControl(networkID)
		state.Control.VR = bytes.Clone(pins.Registry)
		ut, _, err := state.UnicityTree(hashAlgo)
		if err != nil {
			return nil, err
		}
		commitRoundInfo.CurrentRootHash = ut.RootHash()
	}
	commitRoundInfoHash, err := commitRoundInfo.Hash(hashAlgo)
	if err != nil {
		return nil, fmt.Errorf("failed to calculate round info hash: %w", err)
	}

	// QC that commits the genesis block
	commitQc := &rctypes.QuorumCert{
		VoteInfo: commitRoundInfo,
		LedgerCommitInfo: &types.UnicitySeal{
			Version:   1,
			NetworkID: networkID,
			// Usually the round that gets committed is different from
			// the round that commits, but for genesis block they are the same.
			RootChainRoundNumber: commitRoundInfo.RoundNumber,
			Epoch:                commitRoundInfo.Epoch,
			Timestamp:            commitRoundInfo.Timestamp,
			Hash:                 commitRoundInfo.CurrentRootHash,
			PreviousHash:         commitRoundInfoHash,
			Signatures:           nil, // QuorumCert.Signatures field is used
		},
		Signatures: nil, // root validators agree on the first block by running the same software, no need to sign
	}

	return &ExecutedBlock{
		BlockData: genesisBlock,
		HashAlgo:  hashAlgo,

		// the same QC accepts the genesis block and commits it, usually commit comes later
		Qc:         commitQc,
		CommitQc:   commitQc,
		RootHash:   commitQc.LedgerCommitInfo.Hash,
		ShardState: state,
	}, nil
}
