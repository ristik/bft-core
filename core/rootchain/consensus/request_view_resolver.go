package consensus

import (
	"crypto"
	"errors"
	"fmt"

	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-go-base/types"
)

// ParentSource supplies the shard state requests are judged against, with the reference that belongs to it and the identity of its block:
// the committed root for collecting (storage.BlockStore.CommittedShardParent), the exact parent for a proposal (ProposalParents).
type ParentSource func(partition types.PartitionID, shard types.ShardID) (parent *storage.ShardInfo, parentID []byte, err error)

// ErrShardNotInParent says the exact parent of a proposal does not hold the shard: a request for it is not eligible, whatever the committed
// root, which can be a few blocks behind, still holds.
var ErrShardNotInParent = errors.New("the proposal's parent does not hold the shard")

// ProposalParents is the source of the views of one proposal: the snapshot of its parent.
func ProposalParents(parents *storage.RequestParents) ParentSource {
	return func(partition types.PartitionID, shard types.ShardID) (*storage.ShardInfo, []byte, error) {
		si, id := parents.Shard(partition, shard)
		if si == nil {
			return nil, nil, ErrShardNotInParent
		}
		return si, id, nil
	}
}

// RequestViewResolver is the ViewResolver of the view-aware branch: every view is resolved from the committed activation history
// and the verified parent, through the cache when one is given. Missing history or parent is an error.
type RequestViewResolver struct {
	history storage.RequestHistory
	hashAlg crypto.Hash
	parent  ParentSource
	cache   *storage.RequestViewCache
}

// ErrNoParentSource is returned when a resolver is built without the source of the verified parent state.
var ErrNoParentSource = errors.New("no parent source")

func NewRequestViewResolver(h storage.RequestHistory, hashAlg crypto.Hash, parent ParentSource, cache *storage.RequestViewCache) (*RequestViewResolver, error) {
	if h == nil {
		return nil, fmt.Errorf("%w: no committed request history", storage.ErrAssignmentHistory)
	}
	if parent == nil {
		return nil, ErrNoParentSource
	}
	return &RequestViewResolver{history: h, hashAlg: hashAlg, parent: parent, cache: cache}, nil
}

// ForParent is the resolver over the same history whose views are resolved against another parent.
func (r *RequestViewResolver) ForParent(parent ParentSource) ViewResolver {
	c := *r
	c.parent = parent
	return &c
}

func (r *RequestViewResolver) ResolveView(partition types.PartitionID, shard types.ShardID, round uint64, purpose storage.RequestPurpose) (*storage.RequestRoundView, error) {
	parent, parentID, err := r.parent(partition, shard)
	if err != nil {
		return nil, fmt.Errorf("%w: parent state of %s-%s: %w", storage.ErrAssignmentHistory, partition, shard, err)
	}
	return storage.ResolveParentView(r.history, parent, parentID, round, r.hashAlg, purpose, r.cache)
}
