package storage

import (
	"bytes"
	"cmp"
	"crypto"
	"fmt"
	"slices"
	"strings"

	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-go-base/types"
)

// RequestParents is the one snapshot the leader selects the requests and timeouts of a block with: the shards' states in the parent, each
// with the reference the block derives from the certificate it carries. The executor of every root, the leader's included, derives the same.
type RequestParents struct {
	id         []byte
	parentTime uint64
	shards     map[types.PartitionShardID]*ShardInfo
}

// RequestParents is the snapshot for a block that extends the block of round and carries qc, the certificate for it (nil for the first
// block of an epoch).
func (x *BlockStore) RequestParents(round uint64, qc *rctypes.QuorumCert) (*RequestParents, error) {
	block, shards, err := x.tree().requestShards(round, qc)
	if err != nil {
		return nil, err
	}
	id, err := block.Hash(crypto.SHA256)
	if err != nil {
		return nil, fmt.Errorf("hashing the parent block: %w", err)
	}
	return NewRequestParents(id, block.Timestamp, shards...), nil
}

// requestShards copies the shards of the round's block under the tree lock: a commit of an earlier block writes the certification responses of
// its descendants (propagateLastCR), and a copy reads them.
func (bt *BlockTree) requestShards(round uint64, qc *rctypes.QuorumCert) (*rctypes.BlockData, []*ShardInfo, error) {
	bt.m.RLock()
	defer bt.m.RUnlock()
	parent, found := bt.roundToNode[round]
	if !found {
		return nil, nil, fmt.Errorf("block for round %v not found", round)
	}
	record, err := timingRecord(parent.data.ShardState.Control)
	if err != nil {
		return nil, nil, err
	}
	shards := make([]*ShardInfo, 0, len(parent.data.ShardState.States))
	for _, si := range parent.data.ShardState.States {
		shards = append(shards, si.withReference(si.Reference.Next(qc)).WithTiming(record))
	}
	return parent.data.BlockData, shards, nil
}

// NewRequestParents is the snapshot of the block id with these shard states; each already has the reference of the block to be proposed.
func NewRequestParents(id []byte, parentTime uint64, shards ...*ShardInfo) *RequestParents {
	p := &RequestParents{id: id, parentTime: parentTime, shards: make(map[types.PartitionShardID]*ShardInfo, len(shards))}
	for _, si := range shards {
		p.shards[types.PartitionShardID{PartitionID: si.PartitionID, ShardID: si.ShardID.Key()}] = si
	}
	return p
}

// ParentTime is the timestamp of the block this snapshot extends.
func (p *RequestParents) ParentTime() uint64 { return p.parentTime }

// Shard is the shard's state in the snapshot (nil for a shard the parent does not hold) and the identity of the parent.
func (p *RequestParents) Shard(partition types.PartitionID, shard types.ShardID) (*ShardInfo, []byte) {
	return p.shards[types.PartitionShardID{PartitionID: partition, ShardID: shard.Key()}], bytes.Clone(p.id)
}

// Shards lists the snapshot's shards in canonical order.
func (p *RequestParents) Shards() []*ShardInfo {
	out := make([]*ShardInfo, 0, len(p.shards))
	for _, si := range p.shards {
		out = append(out, si)
	}
	slices.SortFunc(out, func(a, b *ShardInfo) int {
		return cmp.Or(cmp.Compare(a.PartitionID, b.PartitionID), strings.Compare(a.ShardID.Key(), b.ShardID.Key()))
	})
	return out
}

func (si *ShardInfo) withReference(ref rctypes.ShardReference) *ShardInfo {
	c := *si
	c.Reference = ref
	return &c
}

// WithTiming is the state under the timing record in force in the parent of the block that it is prepared for, nil for the genesis values.
func (si *ShardInfo) WithTiming(record *certification.Pace) *ShardInfo {
	c := *si
	c.timing = record
	return &c
}

// committedShard is what a shard's requests are collected against: its state in the committed root, with the reference that is known now
// that the root is committed, by its own certificate and then by the one that committed it. Collecting is provisional: the leader judges
// every request again on the exact parent of its proposal (RequestParents). A shard whose reference this root cannot derive gets none, and
// its requests wait for the next commit.
func (x *ExecutedBlock) committedShard(key types.PartitionShardID) *ShardInfo {
	si, ok := x.ShardState.States[key]
	if !ok {
		return nil
	}
	ref := rctypes.ShardReference{Round: si.Reference.Round, Time: si.Reference.Time, Epoch: si.Reference.Epoch}
	switch control := x.ShardState.Control; {
	case isEpochAnchorRoot(x) || control != nil && control.Phase == "committed" && control.OrderedRound != x.GetRound():
		// the closing blocks of an epoch carry the final block's entries unchanged, and nothing is certified on them
	case x.Qc != nil:
		ref = si.Reference.Next(x.Qc).Next(x.CommitQc)
	case si.Reference.Inherited || si.Reference.Own:
		ref = rctypes.ShardReference{}
	}
	record, err := timingRecord(x.ShardState.Control)
	if err != nil {
		return nil
	}
	return si.withReference(ref).WithTiming(record)
}
