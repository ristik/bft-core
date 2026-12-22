package storage

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"

	epochtrust "github.com/unicitynetwork/bft-core/core/epoch/trust"
	"github.com/unicitynetwork/bft-core/core/handoff"
	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	handoffmodel "github.com/unicitynetwork/bft-core/core/handoff/model"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/weightvalidation"
	basetypes "github.com/unicitynetwork/bft-go-base/types"
)

// InstallEpochAnchor installs the previously verified old checkpoint as a
// distinct, noncommittable root at A*-1. The proof and new body are verified
// by the caller; this method rechecks the native checkpoint reconstruction.
// Transport is a local/test injection point until H4 supplies the snapshot.
func (x *BlockStore) InstallEpochAnchor(head *abdrc.CommittedBlock, v handoffmodel.VerifiedHandoff, g handoffstate.EpochGenesis) (*rctypes.EpochAnchor, error) {
	if x.profile != ProfileHandoff || head == nil || g.Start < 2 || g.Epoch != v.Epoch+1 ||
		g.Network != v.Record.Network || g.OrderedRound != v.OrderRound || g.Start != v.Record.ActivationRound ||
		!bytes.Equal(g.Root, v.Root) || !bytes.Equal(g.ControlDigest, v.ControlDigest) ||
		!bytes.Equal(g.RecordID, v.RecordID) || !bytes.Equal(g.NextBodyID, v.Record.NextBodyID) ||
		!bytes.Equal(g.FrozenID, v.Record.FrozenID) || !bytes.Equal(g.SuccessorTRHash, v.Record.SuccessorTRHash) {
		return nil, ErrNetworkProfile
	}
	if err := (RecoveryHandoffSnapshot{Head: head, Orchestration: x.orchestration}).VerifyHandoffSnapshot(v); err != nil {
		return nil, err
	}
	a := &rctypes.EpochAnchor{GenesisID: g.ID(), Epoch: g.Epoch, Slot: g.Start - 1, StateRoot: bytes.Clone(v.Root)}
	if err := a.IsValid(); err != nil {
		return nil, err
	}
	x.lock.Lock()
	defer x.lock.Unlock()
	current := x.tree().Root()
	if current.BlockData.Epoch >= a.Epoch {
		if isEpochAnchorRoot(current) && bytes.Equal(current.BlockData.Anchor.GenesisID, a.GenesisID) {
			return a, nil
		}
		return nil, errors.New("successor consensus already started")
	}
	if current.BlockData.Epoch > v.Epoch {
		return nil, errors.New("local root is beyond old handoff epoch")
	}
	// The checkpoint commits a source log; this root must retain exactly that prefix (fetching and verifying what it lacks) before any
	// successor consensus starts, and every later append extends it.
	if err := x.ensureRetainedPrefix(head.Control); err != nil {
		return nil, err
	}
	oldRoot, err := NewRootBlock(head, crypto.SHA256, x.orchestration, ProfileHandoff)
	if err != nil {
		return nil, fmt.Errorf("reconstruct old checkpoint: %w", err)
	}
	// Derive and install the committed successor assignment before the anchor is
	// written. Either order of a crash is repaired from committed history: the
	// install is idempotent and startup reconciles it before any block is read.
	if err := x.installCommittedAssignment(oldRoot, v, g); err != nil {
		return nil, err
	}
	// what the installation derived must be what this root voted for at H, when it executed H
	if err := x.checkInstalledOutput(a.GenesisID, g.Epoch, g.Start, v.Root); err != nil {
		return nil, err
	}
	// What the anchor passes over: the rounds from this root's own position to the old epoch's sealed snapshot, which the snapshot's head is
	// (VerifyHandoffSnapshot binds its round to CommitSealRound). They are owed to the observer in the install's own transaction, with the
	// snapshot's observation as the anchor their reconstruction is judged against.
	var owed *AnchorOwed
	if current.BlockData.Epoch < v.Epoch || current.BlockData.Epoch == v.Epoch && current.BlockData.Round < v.CommitSealRound {
		owed = &AnchorOwed{BelowEpoch: current.BlockData.Epoch, Below: current.BlockData.Round, Epoch: v.Epoch, Sealed: v.CommitSealRound}
		sealed := *oldRoot
		if obs := observationsOf([]*ExecutedBlock{&sealed}, x.observed.Load()); len(obs) == 1 {
			owed.Head = &obs[0]
		}
	}
	oldRoot.BlockData = &rctypes.BlockData{Version: rctypes.VersionHandoff, Epoch: a.Epoch, Round: a.Slot,
		// Preserve the old committed time across the synthetic epoch anchor.
		Timestamp: head.Block.Timestamp, Payload: &rctypes.Payload{Version: rctypes.VersionHandoff}, Anchor: a}
	oldRoot.Qc, oldRoot.CommitQc = nil, nil
	installer, ok := x.storage.(interface {
		InstallEpochAnchorRoot(*ExecutedBlock, *rctypes.EpochAnchor, *AnchorOwed) error
	})
	if !ok {
		return nil, errors.New("atomic epoch anchor storage unavailable")
	}
	if err := installer.InstallEpochAnchorRoot(oldRoot, a, owed); err != nil {
		return nil, err
	}
	tree := newBlockTree(oldRoot, x.storage)
	tree.observed = &x.observed
	x.treeRef.Store(tree)
	return a, nil
}

func (x *BlockStore) RootAnchor() *rctypes.EpochAnchor {
	root := x.tree().Root()
	if isEpochAnchorRoot(root) {
		return root.BlockData.Anchor
	}
	return nil
}

func (x *BlockStore) RootEpoch() uint64 { return x.tree().Root().BlockData.Epoch }

// anchoredCommit returns the installed anchor root's committed record and the
// frozen EVM shard H names, with the retained candidate preimage when H changes the
// assignment.
func (x *BlockStore) anchoredCommit() (*ExecutedBlock, handoffstate.OrderedHandoffRecord, *ShardInfo, []byte, error) {
	root := x.tree().Root()
	if !isEpochAnchorRoot(root) || root.ShardState.Control == nil {
		return nil, handoffstate.OrderedHandoffRecord{}, nil, nil, rctypes.ErrEpochAnchor
	}
	control := root.ShardState.Control
	record, err := decodeOrderedRecord(control.RecordBytes)
	if err != nil || len(control.FrozenParent) != 32 {
		return nil, record, nil, nil, rctypes.ErrEpochAnchor
	}
	configs, err := x.orchestration.ShardConfigs(control.OrderedRound)
	if err != nil {
		return nil, record, nil, nil, err
	}
	key, err := frozenShard(root.ShardState, configs, control.FrozenParent)
	if err != nil {
		return nil, record, nil, nil, rctypes.ErrEpochAnchor
	}
	preimage, err := x.HandoffCandidate(record.NextBodyID)
	if err != nil {
		return nil, record, nil, nil, errors.Join(ErrAssignmentHistory, err)
	}
	return root, record, root.ShardState.States[key], preimage, nil
}

// AnchoredTechnicalRecord selects the committed shard assignment named by H.
// It is available only while the installed snapshot is still the root. For an
// assignment-bearing H the committed record is the one the retained candidate
// derives, so the returned record is the shard's last one in the checkpoint, which
// the caller advances by exactly one shard round; the hash is checked here.
func (x *BlockStore) AnchoredTechnicalRecord(hash []byte) (certification.TechnicalRecord, error) {
	x.lock.RLock()
	defer x.lock.RUnlock()
	root := x.tree().Root()
	if !isEpochAnchorRoot(root) || len(hash) != 32 {
		return certification.TechnicalRecord{}, rctypes.ErrEpochAnchor
	}
	if _, record, si, preimage, err := x.anchoredCommit(); err == nil && len(preimage) != 0 {
		want, err := AssignmentSuccessorTRHash(si, preimage, record.ActivationRound, x.hash)
		if err != nil || !bytes.Equal(want, hash) || !bytes.Equal(record.SuccessorTRHash, hash) {
			return certification.TechnicalRecord{}, rctypes.ErrEpochAnchor
		}
		return si.TR, nil
	}
	var matched *certification.TechnicalRecord
	for _, shard := range root.ShardState.States {
		if shard == nil {
			return certification.TechnicalRecord{}, rctypes.ErrEpochAnchor
		}
		tr, err := handoff.RecertifiedTechnicalRecord(shard.TR, shard.Stat, shard.PrevEpochStat, root.BlockData.Epoch)
		if err != nil {
			return certification.TechnicalRecord{}, err
		}
		digest, err := tr.Hash()
		if err != nil {
			return certification.TechnicalRecord{}, err
		}
		if bytes.Equal(digest, hash) {
			if matched != nil {
				return certification.TechnicalRecord{}, rctypes.ErrEpochAnchor
			}
			matched = &tr
		}
	}
	if matched == nil || matched.Round == 0 {
		return certification.TechnicalRecord{}, rctypes.ErrEpochAnchor
	}
	return *matched, nil
}

// AnchoredAssignmentStep is the EVM assignment context of the committed H: the
// retained candidate's replacement for an assignment handoff, the shard's own
// unchanged assignment for a root-only one.
func (x *BlockStore) AnchoredAssignmentStep(record handoffstate.OrderedHandoffRecord) (handoff.AssignmentStep, error) {
	x.lock.RLock()
	defer x.lock.RUnlock()
	_, committed, si, preimage, err := x.anchoredCommit()
	if err != nil || !bytes.Equal(committed.ID(), record.ID()) {
		return handoff.AssignmentStep{}, rctypes.ErrEpochAnchor
	}
	var installed [32]byte
	if len(si.ShardConfHash) != 32 {
		return handoff.AssignmentStep{}, rctypes.ErrEpochAnchor
	}
	copy(installed[:], si.ShardConfHash)
	if len(preimage) == 0 {
		return handoff.AssignmentStep{OldShardEpoch: si.TR.Epoch, NewShardEpoch: si.TR.Epoch,
			OldActiveConfHash: installed, NewActiveConfHash: installed}, nil
	}
	c, pdr, err := candidateActivatedPDR(preimage, committed.ActivationRound)
	if err != nil {
		return handoff.AssignmentStep{}, err
	}
	newHash, err := epochtrust.PDRHash(pdr)
	if err != nil || c.OldShardEpoch != si.TR.Epoch || !bytes.Equal(c.OldActiveHash, installed[:]) {
		return handoff.AssignmentStep{}, errors.Join(ErrAssignmentHistory, err)
	}
	return handoff.AssignmentStep{Assignment: true, OldShardEpoch: c.OldShardEpoch, NewShardEpoch: pdr.Epoch,
		OldActiveConfHash: installed, NewActiveConfHash: newHash}, nil
}

// AnchoredFrozenParent binds the EVM shard assignment named by H to the last
// certified old EVM block imported in the same verified checkpoint.
func (x *BlockStore) AnchoredFrozenParent(trHash, parent []byte) error {
	if len(parent) != 32 {
		return rctypes.ErrEpochAnchor
	}
	x.lock.RLock()
	defer x.lock.RUnlock()
	root := x.tree().Root()
	if !isEpochAnchorRoot(root) {
		return rctypes.ErrEpochAnchor
	}
	configs, err := x.orchestration.ShardConfigs(root.ShardState.Control.OrderedRound)
	if err != nil {
		return err
	}
	selected, err := frozenShard(root.ShardState, configs, parent)
	if err != nil {
		return rctypes.ErrEpochAnchor
	}
	shard := root.ShardState.States[selected]
	digest, err := RootOnlySuccessorTRHash(shard, root.BlockData.Epoch)
	if err != nil {
		return err
	}
	if bytes.Equal(digest, trHash) {
		return nil
	}
	// An assignment-bearing H commits the derived successor record instead.
	if _, record, si, preimage, cerr := x.anchoredCommit(); cerr == nil && si == shard && len(preimage) != 0 {
		want, werr := AssignmentSuccessorTRHash(si, preimage, record.ActivationRound, x.hash)
		if werr == nil && bytes.Equal(want, trHash) {
			return nil
		}
	}
	return rctypes.ErrEpochAnchor
}

// CommittedAnchorPosition is the block position of the committed head when it is the installed epoch anchor: ok is false once the epoch has
// committed past it (or when there is none).
func (x *BlockStore) CommittedAnchorPosition() (epoch, round uint64, ok bool) {
	local := x.tree().Root()
	if !isEpochAnchorRoot(local) {
		return 0, 0, false
	}
	return local.BlockData.Epoch, local.BlockData.Round, true
}

// VerifyRecoveryAnchor reconstructs the received recovery ShardInfo and P_CTL
// with the production tree, then compares it to the locally proof-verified G.
func (x *BlockStore) VerifyRecoveryAnchor(head *abdrc.CommittedBlock) error {
	_, err := x.reconstructAnchorHead(head)
	return err
}

func (x *BlockStore) reconstructAnchorHead(head *abdrc.CommittedBlock) (*ExecutedBlock, error) {
	if x.profile != ProfileHandoff || head == nil || head.Anchor == nil {
		return nil, rctypes.ErrEpochAnchor
	}
	local := x.tree().Root()
	if !isEpochAnchorRoot(local) {
		return nil, rctypes.ErrEpochAnchor
	}
	installed := local.BlockData.Anchor
	if installed.Epoch != head.Anchor.Epoch || installed.Slot != head.Anchor.Slot ||
		!bytes.Equal(installed.GenesisID, head.Anchor.GenesisID) || !bytes.Equal(installed.StateRoot, head.Anchor.StateRoot) {
		return nil, rctypes.ErrEpochAnchor
	}
	// The peer cannot replace the locally installed checkpoint time floor.
	if head.Block == nil || head.Block.Timestamp != local.BlockData.Timestamp {
		return nil, rctypes.ErrEpochAnchor
	}
	if local.ShardState.Control == nil || head.Control == nil ||
		!bytes.Equal(local.ShardState.Control.Digest(), head.Control.Digest()) {
		return nil, ErrControlCheckpoint
	}

	oldBlock := *head.Block
	oldBlock.Anchor = nil
	oldBlock.Epoch = head.Control.Epoch
	oldBlock.Round = head.Control.OrderedRound
	oldBlock.Qc = nil
	checkpoint := *head
	checkpoint.Block = &oldBlock
	checkpoint.Anchor = nil
	checkpoint.CommitQc = &rctypes.QuorumCert{LedgerCommitInfo: &basetypes.UnicitySeal{Hash: head.Anchor.StateRoot}}
	// The anchor authenticates the shard tree, which omits the last response.
	// Both replays inherit that response from the installed checkpoint.
	checkpoint.ShardInfo = slices.Clone(head.ShardInfo)
	for i := range checkpoint.ShardInfo {
		checkpoint.ShardInfo[i].UC, checkpoint.ShardInfo[i].TR = nil, nil
		checkpoint.ShardInfo[i].LastQualityPair = nil
	}
	block, err := NewRootBlock(&checkpoint, crypto.SHA256, x.orchestration, ProfileHandoff)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(block.RootHash, head.Anchor.StateRoot) {
		return nil, ErrControlCheckpoint
	}
	for key, shard := range block.ShardState.States {
		installedShard := local.ShardState.States[key]
		if installedShard == nil {
			return nil, ErrControlCheckpoint
		}
		shard.LastCR = installedShard.LastCR
	}
	block.BlockData = head.Block
	block.Qc, block.CommitQc = nil, nil
	return block, nil
}

// NewFromAnchorState restores an already verified local anchor and discards
// divergent pending blocks before applying the received successor suffix.
func (x *BlockStore) NewFromAnchorState(head *abdrc.CommittedBlock) (*BlockStore, error) {
	return x.newFromAnchorState(head, x.storage, 0)
}

// NewFromAnchorStateAt restores the verified local anchor and, in one transaction with it, the fact that the store stood at below: the
// successor suffix began at a head reached over rounds this store never executed. See RecoverFromStateAt.
func (x *BlockStore) NewFromAnchorStateAt(head *abdrc.CommittedBlock, below uint64) (*BlockStore, error) {
	return x.newFromAnchorState(head, x.storage, below)
}

func (x *BlockStore) newFromAnchorState(head *abdrc.CommittedBlock, db PersistentStore, below uint64) (*BlockStore, error) {
	root, err := x.reconstructAnchorHead(head)
	if err != nil {
		return nil, refusedBeforeWrite{err} // nothing is written before NewBlockTreeWithRootBlock
	}
	tree, err := newBlockTreeWithRootBlockAt(root, db, nil, below)
	if err != nil {
		return nil, err
	}
	return withTree(&BlockStore{hash: x.hash, storage: db, genesis: x.genesis,
		orchestration: x.orchestration, profile: x.profile, log: x.log, prefixSource: x.recordFetcher()}, tree), nil
}

// RetainHandoffArtifacts stores the successor body and, for an EVM assignment,
// the candidate preimage a peer's handoff bundle carried, so a root that did not
// order the freeze can derive the same configuration. Different bytes under the
// same body id are refused. A VR handoff's candidate v6 is stored as its Freeze v5
// retains it (the v5 view and the v6 bytes).
func (x *BlockStore) RetainHandoffArtifacts(bodyID, body, preimage []byte) error {
	if archive, ok := x.storage.(interface{ StoreHandoffBody([]byte, []byte) error }); ok && len(body) != 0 {
		if err := archive.StoreHandoffBody(bodyID, body); err != nil {
			return err
		}
	}
	if len(preimage) == 0 {
		return nil
	}
	return retainHandoffCandidate(x.storage, bodyID, preimage)
}

// retainHandoffCandidate retains a committed candidate under its body id: a VR handoff's candidate v6 as a Freeze v5 retains it, the v6 bytes
// and then its v5 view under the candidate key (an interrupted retention is completed from the v6 bytes, handoffEvidenceNeed), else the
// preimage itself. Every write is idempotent for the same bytes, so a retry after a partial retention succeeds.
func retainHandoffCandidate(db any, bodyID, preimage []byte) error {
	archive, ok := db.(interface{ StoreHandoffCandidate([]byte, []byte) error })
	if !ok {
		return ErrAssignmentHistory
	}
	cc, err := resolveCommittedCandidate(preimage)
	if err != nil {
		return err
	}
	if cc.vr {
		vr, ok := db.(interface{ StoreHandoffVRCandidate([]byte, []byte) error })
		if !ok {
			return ErrAssignmentHistory
		}
		if err := vr.StoreHandoffVRCandidate(bodyID, preimage); err != nil {
			return err
		}
	}
	return archive.StoreHandoffCandidate(bodyID, cc.view)
}

// installCommittedAssignment is the BlockStore form of installCommittedAssignmentFrom.
func (x *BlockStore) installCommittedAssignment(oldRoot *ExecutedBlock, v handoffmodel.VerifiedHandoff, g handoffstate.EpochGenesis) error {
	return installCommittedAssignmentFrom(x.storage, x.orchestration, x.hash, oldRoot, v.Record, g.OrderedRound)
}

func readHandoffArtifact(db PersistentStore, name string, id []byte) ([]byte, error) {
	switch name {
	case "candidate":
		if a, ok := db.(candidateSource); ok {
			return a.HandoffCandidate(id)
		}
		return nil, nil
	default:
		if a, ok := db.(interface{ HandoffBody([]byte) ([]byte, error) }); ok {
			return a.HandoffBody(id)
		}
		return nil, ErrAssignmentHistory
	}
}

// installCommittedAssignmentFrom ties the committed H to the EVM shard of the
// verified checkpoint. A root-only H must commit the shard's unchanged technical
// record. An assignment-bearing H must have its retained candidate derive a
// configuration whose successor technical record is exactly the committed one;
// only then is that configuration installed at the activation round. Missing
// candidate or body refuses activation; nothing falls back to the retired set.
// It is idempotent, so startup repeats it for a crash between the anchor write
// and the derived-index write.
func installCommittedAssignmentFrom(db PersistentStore, orchestration Orchestration, hashAlg crypto.Hash,
	oldRoot *ExecutedBlock, record handoffstate.OrderedHandoffRecord, orderedRound uint64) error {
	control := oldRoot.ShardState.Control
	if control == nil || len(control.FrozenParent) != 32 {
		return ErrAssignmentHistory
	}
	configs, err := orchestration.ShardConfigs(orderedRound)
	if err != nil {
		return err
	}
	key, err := frozenShard(oldRoot.ShardState, configs, control.FrozenParent)
	if err != nil {
		return errors.Join(ErrAssignmentHistory, err)
	}
	si := oldRoot.ShardState.States[key]
	preimage, err := retainedCommittedPreimage(db, record.NextBodyID)
	if err != nil {
		return errors.Join(ErrAssignmentHistory, err)
	}
	if len(preimage) == 0 {
		return rootOnlySuccessor(si, record)
	}
	rawBody, err := readHandoffArtifact(db, "body", record.NextBodyID)
	if err != nil || len(rawBody) == 0 {
		return fmt.Errorf("%w: successor body unavailable", ErrAssignmentHistory)
	}
	body, err := decodeRetainedBody(rawBody)
	if err != nil {
		return err
	}
	confs, provenance, err := validateCommittedAssignment(orchestration, hashAlg, oldRoot, record, body, preimage, configs, key)
	if err != nil {
		return err
	}
	return InstallDerived(orchestration, confs, provenance)
}

// rootOnlySuccessor is the rule for an H with no retained candidate: it must
// commit the frozen shard's round, recertified with empty quality where
// governed. Any other commitment requires a retained assignment.
func rootOnlySuccessor(si *ShardInfo, record handoffstate.OrderedHandoffRecord) error {
	if si == nil {
		return ErrAssignmentHistory
	}
	digest, err := RootOnlySuccessorTRHash(si, record.Epoch+1)
	if err != nil || !bytes.Equal(digest, record.SuccessorTRHash) {
		return fmt.Errorf("%w: the committed successor technical record is neither the shard's own nor derived from a retained assignment",
			ErrAssignmentHistory)
	}
	return nil
}

// ValidateCommittedAssignment checks a candidate against the authenticated old checkpoint
// and this store's committed assignment history before the caller writes any successor trust.
// Installation and startup repair repeat the state-dependent checks before writing the derived index.
func (x *BlockStore) ValidateCommittedAssignment(head *abdrc.CommittedBlock, record handoffstate.OrderedHandoffRecord, rawBody, preimage []byte, lookup func(uint64) (VerifiedActivation, bool)) error {
	oldRoot, err := NewRootBlock(head, x.hash, x.orchestration, ProfileHandoff)
	if err != nil {
		return err
	}
	configs, err := x.orchestration.ShardConfigs(record.OrderedRound)
	if err != nil {
		return err
	}
	key, err := frozenShard(oldRoot.ShardState, configs, oldRoot.ShardState.Control.FrozenParent)
	if err != nil {
		return err
	}
	body, err := decodeRetainedBody(rawBody)
	if err != nil {
		return err
	}
	c, err := decodeCommittedCandidate(preimage)
	if err != nil {
		return err
	}
	if c.Supersedes != nil {
		si := oldRoot.ShardState.States[key]
		if si.TR.Epoch == si.IR.Epoch {
			return errors.Join(ErrSupersessionInvalid, ErrNothingToSupersede)
		}
		chain, err := CommittedChain(x.orchestration, si.PartitionID, si.ShardID, si.IR.Epoch)
		if err != nil {
			return errors.Join(ErrSupersessionInvalid, err)
		}
		chain.Steps = slices.DeleteFunc(chain.Steps, func(step assignment.ChainStep) bool { return step.ShardEpoch > si.TR.Epoch })
		if err := x.authenticateSupersessionChain(chain, key, lookup); err != nil {
			return errors.Join(ErrSupersessionInvalid, err)
		}
	}
	_, _, err = validateCommittedAssignment(x.orchestration, x.hash, oldRoot, record, body, preimage, configs, key)
	return err
}

// authenticateSupersessionChain treats the derived index only as a list of links to
// reconstruct. Every link must be this pair's verified record and retained preimage,
// derive the indexed configuration, and independently bind its own pending prefix.
func (x *BlockStore) authenticateSupersessionChain(chain assignment.Chain, key basetypes.PartitionShardID,
	lookup func(uint64) (VerifiedActivation, bool)) error {
	previous := chain.BaseActiveHash
	for i, step := range chain.Steps {
		if lookup == nil {
			return ErrAssignmentHistory
		}
		entry, ok := lookup(step.RootEpoch)
		if !ok {
			return ErrAssignmentHistory
		}
		v, _, ok := entry.Handoff()
		if !ok || !bytes.Equal(v.RecordID, step.RecordID) {
			return ErrAssignmentHistory
		}
		id := entry.BodyID()
		// the activation checks the digest the body binds (a VR step's candidate v6); the chain index and its links read the v5 view
		preimage, err := retainedCommittedPreimage(x.storage, id[:])
		if err != nil {
			return errors.Join(ErrAssignmentHistory, err)
		}
		act, err := ActivationFromVerifiedV3(entry, v.Record, preimage, x.hash, 1)
		if err != nil {
			return err
		}
		cc, err := resolveCommittedCandidate(preimage)
		if err != nil {
			return err
		}
		c, err := assignment.DecodeCommittedCandidate(cc.view)
		if err != nil {
			return err
		}
		digest := sha256.Sum256(cc.view)
		if act.pdr.PartitionID != key.PartitionID || act.pdr.ShardID.Key() != key.ShardID ||
			act.pdr.Epoch != step.ShardEpoch || !bytes.Equal(act.confHash, step.ConfHash) ||
			!bytes.Equal(digest[:], step.CandidateDigest) || c.OldShardEpoch != chain.BaseShardEpoch+uint64(i) ||
			!bytes.Equal(c.OldActiveHash, previous) {
			return ErrAssignmentHistory
		}
		if i == 0 && c.Supersedes != nil {
			return errors.Join(ErrSupersessionInvalid, ErrNothingToSupersede)
		}
		if i > 0 {
			prefix := chain
			prefix.Steps = chain.Steps[:i]
			if err := CheckSupersessionChainLength(i); err != nil {
				return err
			}
			if err := assignment.VerifyChain(c.Supersedes, prefix); err != nil {
				return errors.Join(ErrSupersessionInvalid, err)
			}
		}
		previous = step.ConfHash
	}
	return nil
}

func validateCommittedAssignment(orchestration Orchestration, hashAlg crypto.Hash, oldRoot *ExecutedBlock,
	record handoffstate.OrderedHandoffRecord, body retainedBody, preimage []byte,
	configs map[basetypes.PartitionShardID]*basetypes.PartitionDescriptionRecord, key basetypes.PartitionShardID) ([]*basetypes.PartitionDescriptionRecord, []byte, error) {
	si := oldRoot.ShardState.States[key]
	confs, provenance, _, err := deriveActivatedConfigs(record, body, preimage, oldRoot.ShardState.States, configs)
	if err != nil {
		return nil, nil, err
	}
	pdr := confs[0]
	c, err := decodeCommittedCandidate(preimage)
	if err != nil {
		return nil, nil, errors.Join(ErrAssignmentHistory, err)
	}
	succ, err := c.Successor()
	if err != nil {
		return nil, nil, errors.Join(ErrAssignmentHistory, err)
	}
	// Recovery may already hold this handoff's derived successor. Reconstruct only the committed prefix installed in the
	// authenticated old checkpoint, never that successor or anything indexed after it.
	chain, err := CommittedChain(orchestration, si.PartitionID, si.ShardID, si.IR.Epoch)
	if err != nil {
		return nil, nil, errors.Join(ErrSupersessionInvalid, err)
	}
	chain.Steps = slices.DeleteFunc(chain.Steps, func(step assignment.ChainStep) bool { return step.ShardEpoch > si.TR.Epoch })
	if c.Supersedes != nil {
		if err := verifySupersessionChain(c.Supersedes, si, chain); err != nil {
			return nil, nil, err
		}
	} else if si.TR.Epoch != si.IR.Epoch {
		return nil, nil, ErrAssignmentAckPending
	}
	if err := verifyShardChanges(c, oldRoot.ShardState.States, configs); err != nil {
		return nil, nil, errors.Join(ErrAssignmentHistory, err)
	}
	if err := assignment.VerifyInstalledWith(weightvalidation.EVMRules(body.mode), c, succ, configs[key], nil); err != nil {
		return nil, nil, errors.Join(ErrAssignmentHistory, err)
	}
	if body.derived {
		if err := assignment.CheckMemberCeiling(c, configs[key]); err != nil {
			return nil, nil, errors.Join(ErrAssignmentHistory, err)
		}
	}
	// The same state-dependent kind rules freeze admission runs: exact incumbent K, continuity, lineage and the recovery allowance.
	history, ok := orchestration.(identityHistory)
	if !ok {
		return nil, nil, errors.Join(ErrAssignmentHistory, fmt.Errorf("%w: orchestration keeps no incumbent baseline", ErrLifecycle))
	}
	policy, err := ContinuityPolicy(configs[key])
	if err != nil {
		return nil, nil, errors.Join(ErrAssignmentHistory, err)
	}
	lctx, err := lifecycleOver(history, si.PartitionID, si.ShardID, si.IR.Epoch, configs[key], policy, chain)
	if err != nil {
		return nil, nil, errors.Join(ErrAssignmentHistory, err)
	}
	if err := assignment.VerifyLifecycle(c, lctx); err != nil {
		return nil, nil, errors.Join(ErrAssignmentHistory, err)
	}
	tr, err := successorTechnicalRecord(si, pdr, hashAlg, c.Identities)
	if err != nil {
		return nil, nil, err
	}
	digest, err := tr.Hash()
	if err != nil || !bytes.Equal(digest, record.SuccessorTRHash) {
		return nil, nil, fmt.Errorf("%w: derived successor technical record differs from H", ErrAssignmentHistory)
	}
	return confs, provenance, nil
}

// repairCommittedAssignment runs before the block tree is loaded. When the
// stored root is an epoch anchor, the derived configuration for its committed H
// is recomputed from committed data and installed if the crash lost it, so the
// first successor block, frontier service and voting never see the retired set.
func repairCommittedAssignment(db PersistentStore, orchestration Orchestration, hashAlg crypto.Hash, profile uint64) error {
	if profile != ProfileHandoff {
		return nil
	}
	blocks, err := db.LoadBlocks()
	if err != nil || len(blocks) == 0 {
		return err
	}
	idx := slices.IndexFunc(blocks, func(b *ExecutedBlock) bool { return b.CommitQc != nil || isEpochAnchorRoot(b) })
	if idx < 0 || !isEpochAnchorRoot(blocks[idx]) {
		return nil
	}
	root := blocks[idx]
	control := root.ShardState.Control
	if control == nil || control.Phase != "committed" {
		return nil
	}
	record, err := decodeOrderedRecord(control.RecordBytes)
	if err != nil {
		return errors.Join(ErrAssignmentHistory, err)
	}
	return installCommittedAssignmentFrom(db, orchestration, hashAlg, root, record, control.OrderedRound)
}
