package storage

import (
	"bytes"
	"crypto"
	"fmt"

	basetypes "github.com/unicitynetwork/bft-go-base/types"

	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
)

// Per-round inclusion of a duty replay (PR 3 prerequisite, closing the limit of review #1581 P2-1; the contiguity design's shard binding). An
// archive's observation list is a claim. Each observation therefore carries, besides the certificate of its own root block (the QC whose vote
// info names the block's round, epoch, parent, time and unicity tree root: VerifyObservationPosition), the path of the observed shard's leaf in
// that very block's unicity tree: the input record the block's shard state carried, the technical record and configuration hash the leaf
// commits, and the shard and unicity tree certificates. Recomputing the leaf and its path must give the root hash the block's QC signs, under
// the configured EVM partition and shard: root equality alone is not enough, because another shard's genuine leaf leads to the same root.
//
// So an observation proves exactly one thing: the certified root block at its position held that shard state. That the block was committed,
// and that no committed block was left out, is what JudgeReplayRange proves from the parent links and the range's authenticated ends. The
// proof's certificate is a unicity certificate without a seal: the block's QC takes the seal's place, and nothing about a quiet shard's last
// seal (issued at some earlier round, in some earlier epoch) is needed or trusted.

// ObservationProofTarget names the shard an archive's observations belong to, the network, and the shard configuration hashes the importer
// accepts for it.
type ObservationProofTarget struct {
	Partition basetypes.PartitionID
	Shard     basetypes.ShardID
	Network   uint64
	// ConfHashes are the shard configuration hashes the import authenticates as this shard's (the configurations it was given and the ones
	// the authenticated snapshots name). Empty skips the membership check; the certificate is still checked against its own hash.
	ConfHashes map[[32]byte]struct{}
}

// check is the proof's consistency with the observation it travels with, checkable without any trust anchor: the certificate certifies the
// input record the observation was made from, that record is the observed block at the observed state and shard round, and the technical
// record is the one the certificate's TR hash binds. A certificate that does not certify its own observation is a transport fault, not a
// proof.
func (p *ObservationProof) check(o ObservationInput) error {
	switch {
	case p == nil || p.IR == nil:
		return fmt.Errorf("%w: no input record", ErrObservationProof)
	case p.UC == nil || p.UC.InputRecord == nil:
		return fmt.Errorf("%w: no certificate for the input record", ErrObservationProof)
	case p.TR == nil:
		return fmt.Errorf("%w: no technical record", ErrObservationProof)
	}
	equal, err := basetypes.EqualIR(p.UC.InputRecord, p.IR)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrObservationProof, err)
	}
	if !equal {
		return fmt.Errorf("%w: the certificate certifies another input record than the one it carries", ErrObservationProof)
	}
	switch {
	case !bytes.Equal(p.IR.BlockHash, o.BlockHash[:]):
		return fmt.Errorf("%w: the input record names block %x, the observation %x", ErrObservationProof, p.IR.BlockHash, o.BlockHash)
	case !bytes.Equal(p.IR.Hash, o.StateRoot[:]):
		return fmt.Errorf("%w: the input record names state %x, the observation %x", ErrObservationProof, p.IR.Hash, o.StateRoot)
	case p.IR.RoundNumber != o.ShardRound:
		return fmt.Errorf("%w: the input record is at shard round %d, the observation at %d", ErrObservationProof, p.IR.RoundNumber, o.ShardRound)
	}
	trHash, err := p.TR.Hash()
	if err != nil {
		return fmt.Errorf("%w: hashing the technical record: %v", ErrObservationProof, err)
	}
	if !bytes.Equal(trHash, p.UC.TRHash) {
		return fmt.Errorf("%w: the technical record is not the one the certificate binds", ErrObservationProof)
	}
	return nil
}

// sameCertifiedRecord reports whether two proofs carry the same shard input record. A quiet shard repeats one block across root rounds, and
// each repeat proves the record by its own round's tree, so the paths may differ; what may not differ is the record. Two records for one
// block are a substitution.
func sameCertifiedRecord(a, b *ObservationProof) bool {
	if a == nil || b == nil {
		return a == b
	}
	if a.IR == nil || b.IR == nil {
		return false
	}
	equal, err := basetypes.EqualIR(a.IR, b.IR)
	return err == nil && equal
}

// verifyObservationInclusion checks that an observation's shard state is the observed shard's leaf of its own root block's unicity tree: the
// leaf recomputed from the proof's input record, technical record hash and configuration hash, up the shard tree and the unicity tree paths of
// the target partition and shard, gives the root hash the block's certificate signs. It reads the certificate's vote info only: the caller
// verifies the certificate itself first (JudgeReplayRange does, through VerifyObservationPosition), so it must never be called on an
// observation whose position is unverified.
func verifyObservationInclusion(o ObservationInput, target ObservationProofTarget) error {
	if o.Proof == nil {
		return fmt.Errorf("%w: observation (%d,%d) of block %x", ErrObservationUnproven, o.RootEpoch, o.RootRound, o.BlockHash)
	}
	if err := o.Proof.check(o); err != nil {
		return err
	}
	if o.QC == nil || o.QC.VoteInfo == nil || len(o.QC.VoteInfo.CurrentRootHash) == 0 {
		return fmt.Errorf("%w: observation (%d,%d) carries no certificate of its root block", ErrObservationProof, o.RootEpoch, o.RootRound)
	}
	uc := o.Proof.UC
	if uc.UnicityTreeCertificate == nil {
		return fmt.Errorf("%w: observation (%d,%d) carries no unicity tree path", ErrObservationProof, o.RootEpoch, o.RootRound)
	}
	if err := uc.UnicityTreeCertificate.IsValid(target.Partition); err != nil {
		return fmt.Errorf("%w: the path is not of partition %s: %v", ErrObservationProof, target.Partition, err)
	}
	if err := certification.CheckCertificateStructure(uc); err != nil {
		return fmt.Errorf("%w: observation (%d,%d): %v", ErrObservationProof, o.RootEpoch, o.RootRound, err)
	}
	if err := uc.ShardTreeCertificate.IsValid(target.Shard); err != nil {
		return fmt.Errorf("%w: the path is not of shard %s: %v", ErrObservationProof, target.Shard, err)
	}
	if len(target.ConfHashes) > 0 {
		var hash [32]byte
		if len(uc.ShardConfHash) != len(hash) {
			return fmt.Errorf("%w: the leaf names no shard configuration hash", ErrObservationProof)
		}
		copy(hash[:], uc.ShardConfHash)
		if _, ok := target.ConfHashes[hash]; !ok {
			return fmt.Errorf("%w: the leaf commits the shard configuration %x, which the import does not authenticate", ErrObservationProof, hash)
		}
	}
	leafRoot, err := uc.ShardTreeCertificate.ComputeCertificateHash(o.Proof.IR, uc.TRHash, uc.ShardConfHash, crypto.SHA256)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrObservationProof, err)
	}
	root, err := uc.UnicityTreeCertificate.EvalAuthPath(leafRoot, crypto.SHA256)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrObservationProof, err)
	}
	if !bytes.Equal(root, o.QC.VoteInfo.CurrentRootHash) {
		return fmt.Errorf("%w: observation (%d,%d): the shard's path leads to root %x, its block's certificate signs %x", ErrObservationProof,
			o.RootEpoch, o.RootRound, root, o.QC.VoteInfo.CurrentRootHash)
	}
	return nil
}
