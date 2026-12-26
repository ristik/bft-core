package types

import (
	"cmp"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/unicitynetwork/bft-go-base/types"
)

// ShardReferencesDomain separates the digest of the reserved leaf that binds the shard references from every other value of the unicity
// tree, the digest of a bare leader state included.
const ShardReferencesDomain = "unicity/root-shard-references/v1"

// ErrShardReference refuses a shard entry without its reference, or a set of entries that cannot be bound.
var ErrShardReference = errors.New("invalid shard reference")

// ShardReference is what a shard's timeouts and requests are judged against: the seal that certified the shard's current record, as the
// chain shows it. Every root derives it from the blocks alone, so it does not depend on when a root happened to commit.
type ShardReference struct {
	_     struct{} `cbor:",toarray"`
	Round uint64   // root round, time and root epoch of the seal, zero until the shard's first record is certified
	Time  uint64
	Epoch uint64
	// Inherited: a change of a block before this one is not covered yet by a commit the chain shows. Such a shard is pending: it gets
	// neither a request nor a timeout.
	Inherited bool
	// Own: this block changed the shard.
	Own bool
}

// Known reports whether a record of the shard has been certified.
func (r ShardReference) Known() bool { return r.Round != 0 }

// T2TimeElapsed tests the time half of T2 against the certified parent's
// whole seconds. Subtract before comparing and round fractional waits up.
func (r ShardReference) T2TimeElapsed(parentTime uint64, timeout time.Duration) bool {
	if !r.Known() || parentTime < r.Time || timeout <= 0 {
		return false
	}
	seconds := uint64((timeout-1)/time.Second) + 1
	return parentTime-r.Time >= seconds
}

// Committed reports that the shard's last certification is shown committed by the block that holds this reference: no change of the block itself
// or of a block before it still waits for its commit.
func (r ShardReference) Committed() bool { return r.Known() && !r.Inherited && !r.Own }

// Next is the reference in a child of the block r belongs to, before the child changes anything. qc is the certificate for that block, the
// one the child carries. This is the one definition of pending: the shards whose Next is Inherited are pending in the child, and they are
// exactly those a root issues certificates for when it commits the block with the certificate of that child.
//
// A certificate that commits commits the block's parent: the changes from before the block are covered by that seal, the block's own are
// not. The first block of an epoch has no certificate: its parent is the committed end of the previous epoch, so nothing is open.
func (r ShardReference) Next(qc *QuorumCert) ShardReference {
	next := ShardReference{Round: r.Round, Time: r.Time, Epoch: r.Epoch}
	switch {
	case qc == nil:
	case qc.LedgerCommitInfo == nil || qc.LedgerCommitInfo.RootChainRoundNumber == 0:
		next.Inherited = r.Inherited || r.Own
	default:
		if r.Inherited {
			seal := qc.LedgerCommitInfo
			next.Round, next.Time, next.Epoch = seal.RootChainRoundNumber, seal.Timestamp, seal.Epoch
		}
		next.Inherited = r.Own
	}
	return next
}

// ShardReferenceEntry is the reference of one shard, as the state root binds it.
type ShardReferenceEntry struct {
	_         struct{} `cbor:",toarray"`
	Partition types.PartitionID
	Shard     types.ShardID
	Reference ShardReference
}

// ReservedLeaf is the unicity tree leaf of the reserved leader partition: the references of all active shards in canonical order and the
// leader state of an epoch that has one. It is nil only for a block with neither. A state that holds shards always has the leaf, so an
// absent one never reads as "nothing pending": the root computed without it is another root.
func ReservedLeaf(leader *LeaderState, entries []ShardReferenceEntry) (*types.UnicityTreeData, error) {
	if leader == nil && len(entries) == 0 {
		return nil, nil
	}
	var leaderDigest []byte
	if leader != nil {
		var err error
		if leaderDigest, err = leader.Digest(); err != nil {
			return nil, err
		}
	}
	entries = slices.Clone(entries)
	order := func(a, b ShardReferenceEntry) int {
		return cmp.Or(cmp.Compare(a.Partition, b.Partition), strings.Compare(a.Shard.Key(), b.Shard.Key()))
	}
	slices.SortFunc(entries, order)
	for i := 1; i < len(entries); i++ {
		if order(entries[i-1], entries[i]) == 0 {
			return nil, fmt.Errorf("%w: shard %s - %s has two entries", ErrShardReference, entries[i].Partition, entries[i].Shard)
		}
	}
	raw, err := types.Cbor.Marshal([]any{ShardReferencesDomain, leaderDigest, entries})
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrShardReference, err)
	}
	digest := sha256.Sum256(raw)
	return &types.UnicityTreeData{Partition: LeaderPartition, ShardTreeRoot: digest[:]}, nil
}
