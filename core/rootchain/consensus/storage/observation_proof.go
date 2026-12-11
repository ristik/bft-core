package storage

import (
	"bytes"
	"crypto"
	"fmt"

	"github.com/unicitynetwork/bft-core/core/quorumweight"
	basetypes "github.com/unicitynetwork/bft-go-base/types"
)

// Per-round certification of a duty replay (PR 3 prerequisite, closing the limit of review #1581 P2-1). An archive's observation list is a
// claim: consecutive round numbers say nothing about whether the blocks were ever certified. Each observation therefore carries the shard
// input record it observed and the shard's unicity certificate for it, and the import verifies both before the observation is staged.
//
// What one certificate proves is exactly one thing: the root committee of the epoch the certificate names certified that shard input record
// at that root position. What it does not prove is that no later certificate replaced the record before the observation's own position, so
// the set is also required to carry its certificates in commit order. What no set of per-round proofs can prove is that no observation was
// left out between the replay's start and the boundary; that is what the boundary anchor and the live differential against a full replay are
// for, and the archive cannot assert it.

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

// sameCertifiedRecord reports whether two proofs certify the same shard input record. The seals may differ: a quiet shard repeats one block
// across root rounds and the committee certifies that repeated record again at each of them, so a repeat carries the certificate of the round
// that repeated it, not the one that first certified it. What may not differ is the record certified: a certificate naming another input
// record for one block is a substitution. The order the seals must keep is checked separately, over the set.
func sameCertifiedRecord(a, b *ObservationProof) bool {
	if a == nil || b == nil {
		return a == b
	}
	if a.IR == nil || b.IR == nil || a.UC == nil || b.UC == nil || a.UC.UnicitySeal == nil || b.UC.UnicitySeal == nil {
		return false
	}
	equal, err := basetypes.EqualIR(a.IR, b.IR)
	return err == nil && equal
}

// VerifyObservationProof checks one observation against the certificate it carries, under tb — the authenticated entry of the root epoch the
// certificate names. tb is chosen by the caller from the certificate's own seal epoch, never from the successor entry's epoch: a quiet
// shard's certificate may have been issued several epochs before the boundary it is replayed at.
//
// The certificate must be of the named shard, name a configuration the import accepts for it, be signed by the epoch's root committee at a
// position at or before the observation's, and (when it was issued by the observation's own position) carry that position's time. Timestamps
// are compared only where they are comparable: a repeat at a later root round carries the certificate of the round that certified the block,
// whose time is not the repeat's.
func VerifyObservationProof(o ObservationInput, tb basetypes.RootTrustBase, target ObservationProofTarget) error {
	if o.Proof == nil {
		return fmt.Errorf("%w: observation (%d,%d) of block %x", ErrObservationUnproven, o.RootEpoch, o.RootRound, o.BlockHash)
	}
	if err := o.Proof.check(o); err != nil {
		return err
	}
	uc := o.Proof.UC
	seal := uc.UnicitySeal
	if tb == nil {
		return fmt.Errorf("%w: no authenticated trust base for the certificate's epoch %d", ErrObservationProof, seal.Epoch)
	}
	switch {
	case seal.Epoch != tb.GetEpoch():
		return fmt.Errorf("%w: the certificate was issued in epoch %d, its verifier is epoch %d", ErrObservationProof, seal.Epoch, tb.GetEpoch())
	case uint64(seal.NetworkID) != target.Network || uint64(tb.GetNetworkID()) != target.Network:
		return fmt.Errorf("%w: the certificate is of network %d, the import of %d", ErrObservationProof, seal.NetworkID, target.Network)
	case uc.UnicityTreeCertificate == nil || uc.UnicityTreeCertificate.Partition != target.Partition:
		return fmt.Errorf("%w: the certificate is of another partition", ErrObservationProof)
	case !uc.ShardTreeCertificate.Shard.Equal(target.Shard):
		return fmt.Errorf("%w: the certificate is of another shard", ErrObservationProof)
	}
	// The certificate has to have been issued at or before the position the observation claims: the shard's record at that position is the
	// one this certificate last certified. A certificate issued later cannot prove an earlier observation.
	if seal.Epoch > o.RootEpoch || (seal.Epoch == o.RootEpoch && seal.RootChainRoundNumber > o.RootRound) {
		return fmt.Errorf("%w: the certificate was issued at (%d,%d), after the observation's (%d,%d)", ErrObservationProof,
			seal.Epoch, seal.RootChainRoundNumber, o.RootEpoch, o.RootRound)
	}
	// Where the certificate was issued by the observation's own round, the observation and the certificate describe the same committed
	// block, and their times are comparable. A repeat carries the certificate of an older round and is not re-dated by it.
	if seal.Epoch == o.RootEpoch && seal.RootChainRoundNumber == o.RootRound && seal.Timestamp != o.RootUCTime {
		return fmt.Errorf("%w: the certificate was issued at time %d, the observation at %d", ErrObservationProof, seal.Timestamp, o.RootUCTime)
	}
	if len(target.ConfHashes) > 0 {
		var hash [32]byte
		if len(uc.ShardConfHash) != len(hash) {
			return fmt.Errorf("%w: the certificate names no shard configuration hash", ErrObservationProof)
		}
		copy(hash[:], uc.ShardConfHash)
		if _, ok := target.ConfHashes[hash]; !ok {
			return fmt.Errorf("%w: the certificate was issued under the shard configuration %x, which the import does not authenticate", ErrObservationProof, hash)
		}
	}
	// The certificate's own proof: the shard tree path to the unicity tree root the seal signs, and that seal's quorum signatures of the
	// root epoch. The configuration hash it carries was checked for membership above.
	if err := uc.Verify(quorumweight.Checked(tb), crypto.SHA256, target.Partition, target.Shard, nil); err != nil {
		return fmt.Errorf("%w: %v", ErrObservationProof, err)
	}
	return nil
}
