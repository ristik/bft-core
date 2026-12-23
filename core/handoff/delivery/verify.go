// Package handoffdelivery verifies the native root handoff evidence fetched by
// a shard. A peer supplies bytes; the shard selects the old trust from its
// lineage-verified history and checks the complete checkpoint locally.
package handoffdelivery

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/unicitynetwork/bft-core/core/continuity/evmorder"
	"github.com/unicitynetwork/bft-core/core/epoch/trust"
	"github.com/unicitynetwork/bft-core/core/handoff"
	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	handoffmodel "github.com/unicitynetwork/bft-core/core/handoff/model"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/votesig"
	abhash "github.com/unicitynetwork/bft-go-base/hash"
	"github.com/unicitynetwork/bft-go-base/types"
)

var ErrBundle = errors.New("handoff delivery: invalid committed bundle")

// Bundle is the complete data needed at a shard epoch boundary. The proof
// authenticates the control leaf, while the snapshot reconstructs all shard
// leaves under the same committed root.
type Bundle struct {
	_        struct{} `cbor:",toarray"`
	Proof    handoff.OldCommitProof
	Body     trust.TrustBaseBodyV2
	Snapshot *abdrc.CommittedBlock
	// Candidate is the H3 EVM assignment candidate preimage (successor PDR and
	// possession proofs), carried once. It is empty for a root-only handoff.
	Candidate []byte
}

// legacyBundle is the persisted shape before the candidate field existed.
type legacyBundle struct {
	_        struct{} `cbor:",toarray"`
	Proof    handoff.OldCommitProof
	Body     trust.TrustBaseBodyV2
	Snapshot *abdrc.CommittedBlock
}

// EncodeBundle writes the legacy shape for a root-only bundle, so its bytes are
// unchanged, and the candidate-carrying shape otherwise.
func EncodeBundle(b Bundle) ([]byte, error) {
	if len(b.Candidate) == 0 {
		return types.Cbor.Marshal(legacyBundle{Proof: b.Proof, Body: b.Body, Snapshot: b.Snapshot})
	}
	return types.Cbor.Marshal(b)
}

// DecodeBundle accepts exactly the two canonical persisted shapes and refuses
// everything else; a shape is never reinterpreted as the other.
func DecodeBundle(raw []byte) (Bundle, error) {
	var current Bundle
	if err := types.Cbor.Unmarshal(raw, &current); err == nil && len(current.Candidate) != 0 {
		if canonical, err := types.Cbor.Marshal(current); err == nil && bytes.Equal(canonical, raw) {
			return current, nil
		}
		return Bundle{}, ErrBundle
	}
	var old legacyBundle
	if err := types.Cbor.Unmarshal(raw, &old); err != nil {
		return Bundle{}, ErrBundle
	}
	if canonical, err := types.Cbor.Marshal(old); err != nil || !bytes.Equal(canonical, raw) {
		return Bundle{}, ErrBundle
	}
	return Bundle{Proof: old.Proof, Body: old.Body, Snapshot: old.Snapshot}, nil
}

type Verified struct {
	Genesis handoffstate.EpochGenesis
	Record  handoff.VerifiedRecord
	Shard   abdrc.ShardInfo
	// NextConfHash is the full shard configuration hash the root certifies once this handoff activates: the
	// activated assignment's for an EVM assignment step, otherwise the unchanged expected hash.
	NextConfHash []byte
}

// TransitionTechnicalRecord supplies the record used to build the handoff
// acknowledgement. A root-only change in the governed profile recertifies
// the same shard round with a new empty quality summary.
func (v Verified) TransitionTechnicalRecord(step handoff.AssignmentStep) (certification.TechnicalRecord, error) {
	if step.Assignment {
		return v.Shard.IRTR, nil
	}
	return handoff.RecertifiedTechnicalRecord(v.Shard.IRTR, v.Shard.Stat, v.Shard.PrevEpochStat, v.Genesis.Epoch)
}

// Verify requires the caller's authenticated old trust base and exact local
// shard configuration hash. It does not trust any identity supplied by a peer.
func Verify(bundle Bundle, old *types.RootTrustBaseV1, partition types.PartitionID, shard types.ShardID, shardConfHash []byte) (Verified, error) {
	return VerifySigning(bundle, old, votesig.Config{Scheme: votesig.SchemeLegacy}, partition, shard, shardConfHash)
}

// VerifySigning is Verify by the rule of the old epoch: cfg is its signing configuration, and the commit QC of the proof must be in the
// wire form the configuration requires. Verify is VerifySigning in the legacy scheme, for the verifiers (shard-side history stores) that
// hold no signing configuration of their own.
func VerifySigning(bundle Bundle, old *types.RootTrustBaseV1, cfg votesig.Config, partition types.PartitionID, shard types.ShardID, shardConfHash []byte) (Verified, error) {
	if cfg.UTBFinal { // the V3 history installs such an epoch; a V2 bundle never does
		return Verified{}, fmt.Errorf("%w: %w", ErrBundle, handoff.ErrFinalNeedsV3)
	}
	v, err := handoff.VerifyOldCommitProofSigning(bundle.Proof, old, cfg)
	if err != nil {
		return Verified{}, fmt.Errorf("%w: old commit: %v", ErrBundle, err)
	}
	verified := handoffmodel.VerifiedHandoff{RecordID: v.RecordID[:], Root: v.StateRoot[:],
		ControlDigest: v.ControlDigest[:], OrderRound: v.OrderRound,
		CommitSealRound: v.CommitSealRound, Epoch: v.SignerEpoch, Record: bundle.Proof.Record}
	g, err := handoffmodel.DeriveEpochGenesis(verified, bundle.Body)
	if err != nil {
		return Verified{}, fmt.Errorf("%w: successor body: %v", ErrBundle, err)
	}
	// The successor body binds exactly one candidate. A handoff that changes only the root members has no delivered
	// preimage: its digest is recomputable from the body, so a candidate cannot be dropped from an assignment step.
	r := bundle.Proof.Record
	var digest [32]byte
	if len(bundle.Candidate) != 0 {
		digest = sha256.Sum256(bundle.Candidate)
	} else {
		var derr error
		if digest, derr = handoffstate.D4OperatorCandidateDigest(bundle.Body.Members); derr != nil {
			return Verified{}, fmt.Errorf("%w: operator candidate: %v", ErrBundle, derr)
		}
	}
	if !bytes.Equal(bundle.Body.ChangeRecordHash, handoffstate.D4CandidateContextHash(r.Network, r.PredecessorBodyID, r.Attempt, digest[:], bundle.Body.EarliestActivation)) {
		return Verified{}, fmt.Errorf("%w: candidate does not match the successor body's change record", ErrBundle)
	}
	nextConf := bytes.Clone(shardConfHash)
	if len(bundle.Candidate) != 0 {
		_, activated, derr := assignment.ActivatedFromPreimage(bundle.Candidate, r.ActivationRound)
		if derr != nil {
			return Verified{}, fmt.Errorf("%w: candidate: %v", ErrBundle, derr)
		}
		if nextConf, derr = activated.Hash(crypto.SHA256); derr != nil || len(nextConf) != 32 {
			return Verified{}, fmt.Errorf("%w: activated configuration hash", ErrBundle)
		}
	}
	target, err := VerifySnapshot(bundle.Proof, v, bundle.Snapshot, partition, shard, shardConfHash)
	if err != nil {
		return Verified{}, err
	}
	return Verified{Genesis: g, Record: v, Shard: target, NextConfHash: nextConf}, nil
}

// VerifySnapshot checks the native recovery checkpoint of a handoff against the old committee's verified commit: the same QC, the
// control state the record committed, and the complete shard tree under the committed root, with the local shard's own
// configuration hash. It is the part of Verify that does not depend on the successor body's version, so the V2 and V3 bundles share it.
func VerifySnapshot(proof handoff.OldCommitProof, v handoff.VerifiedRecord, s *abdrc.CommittedBlock, partition types.PartitionID, shard types.ShardID, shardConfHash []byte) (abdrc.ShardInfo, error) {
	if s == nil || s.Block == nil || s.Control == nil || s.CommitQc == nil || s.CommitQc.LedgerCommitInfo == nil ||
		s.Block.Epoch != v.SignerEpoch || s.Block.Round != v.CommitSealRound || !s.Control.Matches(proof.Record) ||
		!bytes.Equal(s.Control.Digest(), v.ControlDigest[:]) || !bytes.Equal(s.CommitQc.LedgerCommitInfo.Hash, v.StateRoot[:]) {
		return abdrc.ShardInfo{}, ErrBundle
	}
	proofQC, err := types.Cbor.Marshal(proof.CommitQC)
	if err != nil {
		return abdrc.ShardInfo{}, err
	}
	snapshotQC, err := types.Cbor.Marshal(s.CommitQc)
	if err != nil || !bytes.Equal(proofQC, snapshotQC) {
		return abdrc.ShardInfo{}, ErrBundle
	}
	if err := CheckSnapshotSeal(s, proof); err != nil {
		return abdrc.ShardInfo{}, err
	}
	root, target, err := snapshotRoot(s, partition, shard)
	if err != nil || !bytes.Equal(root, v.StateRoot[:]) || target == nil ||
		!bytes.Equal(target.ShardConfHash, shardConfHash) {
		return abdrc.ShardInfo{}, ErrBundle
	}
	return *target, nil
}

// CheckSnapshotSeal requires the block of a checkpoint to carry the time, epoch and round of the commit seal the old committee's proof verified,
// the rule root recovery has for a committed head (abdrc.StateMsg). The committed state root does not cover the block's time, and the epoch anchor
// takes it over: the first block of the new epoch must not be earlier (ruling 1 of #1511). Roots and shards check it before they store a package.
func CheckSnapshotSeal(s *abdrc.CommittedBlock, proof handoff.OldCommitProof) error {
	if s == nil || s.Block == nil || proof.CommitQC == nil || proof.CommitQC.LedgerCommitInfo == nil || s.CommitQc == nil || s.CommitQc.LedgerCommitInfo == nil {
		return fmt.Errorf("%w: the checkpoint has no commit seal", ErrBundle)
	}
	verified := proof.CommitQC.LedgerCommitInfo
	if block, sealed := s.Block.Timestamp, verified.Timestamp; block != sealed {
		return fmt.Errorf("%w: the checkpoint block's time is %d, the verified commit seal's %d", ErrBundle, block, sealed)
	}
	if sealed := s.CommitQc.LedgerCommitInfo.Timestamp; sealed != verified.Timestamp {
		return fmt.Errorf("%w: the checkpoint's commit certificate has time %d, the verified commit seal %d", ErrBundle, sealed, verified.Timestamp)
	}
	if s.Block.Epoch != verified.Epoch || s.Block.Round != verified.RootChainRoundNumber {
		return fmt.Errorf("%w: the checkpoint block is %d/%d, the verified commit seal names %d/%d", ErrBundle, s.Block.Epoch, s.Block.Round,
			verified.Epoch, verified.RootChainRoundNumber)
	}
	return nil
}

func snapshotRoot(s *abdrc.CommittedBlock, partition types.PartitionID, shard types.ShardID) ([]byte, *abdrc.ShardInfo, error) {
	groups := make(map[types.PartitionID][]abdrc.ShardInfo)
	seen := make(map[types.PartitionShardID]struct{})
	var target *abdrc.ShardInfo
	for i := range s.ShardInfo {
		entry := &s.ShardInfo[i]
		key := types.PartitionShardID{PartitionID: entry.Partition, ShardID: entry.Shard.Key()}
		if rctypes.ReservedPartition(entry.Partition) || entry.IR == nil || entry.Reference == nil || len(entry.ShardConfHash) != 32 {
			return nil, nil, ErrBundle
		}
		if _, duplicate := seen[key]; duplicate {
			return nil, nil, ErrBundle
		}
		if err := entry.QualityPreimagesValid(); err != nil {
			return nil, nil, errors.Join(ErrBundle, err)
		}
		stat := abhash.New(crypto.SHA256.New())
		stat.WriteRaw(entry.PrevEpochStat)
		stat.Write(entry.Stat)
		statHash, err := stat.Sum()
		if err != nil || !bytes.Equal(statHash, entry.IRTR.StatHash) {
			return nil, nil, ErrBundle
		}
		fees := abhash.New(crypto.SHA256.New())
		fees.WriteRaw(entry.PrevEpochFees)
		fees.Write(entry.Fees)
		feeHash, err := fees.Sum()
		if err != nil || !bytes.Equal(feeHash, entry.IRTR.FeeHash) {
			return nil, nil, ErrBundle
		}
		seen[key] = struct{}{}
		groups[entry.Partition] = append(groups[entry.Partition], *entry)
		if entry.Partition == partition && entry.Shard.Equal(shard) {
			target = entry
		}
	}
	if target == nil {
		return nil, nil, ErrBundle
	}
	leaves := []*types.UnicityTreeData{{Partition: handoffstate.D4ControlPartition, ShardTreeRoot: s.Control.Digest()}}
	references := make([]rctypes.ShardReferenceEntry, 0, len(s.ShardInfo))
	for i := range s.ShardInfo {
		entry := &s.ShardInfo[i]
		references = append(references, rctypes.ShardReferenceEntry{Partition: entry.Partition, Shard: entry.Shard, Reference: *entry.Reference})
	}
	reserved, err := rctypes.ReservedLeaf(s.Leader, references)
	if err != nil {
		return nil, nil, errors.Join(ErrBundle, err)
	}
	leaves = append(leaves, reserved)
	var starts []evmorder.Start
	for _, entry := range s.ShardInfo {
		if entry.AssignmentStart != 0 {
			if entry.AssignmentStart > entry.IRTR.Round {
				return nil, nil, ErrBundle
			}
			starts = append(starts, evmorder.Start{Partition: entry.Partition, Shard: entry.Shard, Epoch: entry.IRTR.Epoch, Round: entry.AssignmentStart})
		}
	}
	if digest, err := evmorder.Commitment(starts); err != nil {
		return nil, nil, errors.Join(ErrBundle, err)
	} else if digest != nil {
		leaves = append(leaves, &types.UnicityTreeData{Partition: rctypes.EVMOrderPartition, ShardTreeRoot: digest})
	}
	for partitionID, entries := range groups {
		scheme := make(types.ShardingScheme, 0, len(entries))
		inputs := make([]types.ShardTreeInput, 0, len(entries))
		for _, entry := range entries {
			if entry.Shard.Length() != 0 {
				scheme = append(scheme, entry.Shard)
			}
			trHash, err := entry.IRTR.Hash()
			if err != nil {
				return nil, nil, err
			}
			inputs = append(inputs, types.ShardTreeInput{Shard: entry.Shard, IR: entry.IR, TRHash: trHash,
				ShardConfHash: entry.ShardConfHash})
		}
		shardTree, err := types.CreateShardTree(scheme, inputs, crypto.SHA256)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: shard tree: %v", ErrBundle, err)
		}
		leaves = append(leaves, &types.UnicityTreeData{Partition: partitionID, ShardTreeRoot: shardTree.RootHash()})
	}
	tree, err := types.NewUnicityTree(crypto.SHA256, leaves)
	if err != nil {
		return nil, nil, err
	}
	return tree.RootHash(), target, nil
}
