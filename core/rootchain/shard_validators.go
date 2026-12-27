package rootchain

import (
	"context"
	"sync/atomic"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
)

// shardValidatorsInterval is how old the list of ShardValidators gets. A validator is listed from the moment its assignment is staged, long
// before it has anything to ask.
const shardValidatorsInterval = time.Second

// ShardValidators is the list of all shards' validators for the network, which asks for every frame it receives: it must not wait for the
// consensus manager, so it uses a copy that Follow keeps up to date.
type ShardValidators struct {
	source func() ([]string, error)
	known  atomic.Pointer[map[peer.ID]struct{}]
}

// NewShardValidators reads the list from source (ConsensusManager.ShardValidators) for the first time.
func NewShardValidators(source func() ([]string, error)) *ShardValidators {
	v := &ShardValidators{source: source}
	v.refresh()
	return v
}

// refresh replaces the list. While the source cannot answer, in recovery or during a switch, the last list stays.
func (v *ShardValidators) refresh() {
	nodeIDs, err := v.source()
	if err != nil {
		return
	}
	known := make(map[peer.ID]struct{}, len(nodeIDs))
	for _, s := range nodeIDs {
		if id, err := peer.Decode(s); err == nil {
			known[id] = struct{}{}
		}
	}
	v.known.Store(&known)
}

// Follow keeps the list up to date until ctx is done.
func (v *ShardValidators) Follow(ctx context.Context) {
	t := time.NewTicker(shardValidatorsInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			v.refresh()
		}
	}
}

// Known reports whether the host is a validator of a shard.
func (v *ShardValidators) Known(id peer.ID) bool {
	known := v.known.Load()
	if known == nil {
		return false
	}
	_, ok := (*known)[id]
	return ok
}
