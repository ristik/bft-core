package consensus

import (
	"context"
	"crypto/sha256"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/internal/sourcebudget"
)

// One speculative witness per installed activation. The worker publishes only
// to its own slot, so a late read cannot replace the successor's bytes.
type closureCache struct {
	active  atomic.Pointer[closurePreparation]
	workers sync.WaitGroup
}

type closurePreparation struct {
	epoch  uint64
	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}
	hash   [32]byte
	data   []byte
}

// The first committed block after the anchor carries the closure. A restart
// or recovery may already be past it. Keep the speculative copy only while
// the anchor is the committed head.
func (x *ConsensusManager) syncClosurePreparation(ctx context.Context) {
	epoch, _, atAnchor := x.blockStore().CommittedAnchorPosition()
	if !atAnchor {
		x.closure.clear()
		return
	}
	if x.closure.active.Load() == nil {
		x.closure.prepare(ctx, epoch, x.ClosureWitness)
	}
}

func (c *closureCache) clear() {
	if old := c.active.Swap(nil); old != nil {
		old.cancel()
	}
}

func (c *closureCache) prepare(parent context.Context, epoch uint64, read func(context.Context, uint64) ([]byte, error)) {
	c.clear()
	ctx, cancel := context.WithCancel(parent)
	p := &closurePreparation{epoch: epoch, ctx: ctx, cancel: cancel, done: make(chan struct{})}
	c.active.Store(p)
	c.workers.Add(1)
	go func() {
		defer c.workers.Done()
		defer close(p.done)
		if ctx.Err() != nil {
			return
		}
		data, err := read(ctx, epoch)
		if err == nil && ctx.Err() == nil && len(data) > 0 && len(data) <= storage.MaxWitnessBytes {
			p.hash = sha256.Sum256(data)
			p.data = data
		}
	}()
}

// Wait only for this epoch's preparation and only within the block's
// existing budget. A semantically equivalent proof can have different bytes.
func (c *closureCache) lookup(ctx context.Context, epoch uint64, hash [32]byte) ([]byte, string) {
	p := c.active.Load()
	if p == nil {
		return nil, "not started"
	}
	if p.epoch != epoch {
		return nil, "other epoch"
	}
	select {
	case <-p.done:
		if ctx.Err() != nil {
			return nil, "unfinished"
		}
		if p.ctx.Err() != nil || p.data == nil {
			return nil, "not local"
		}
		if p.hash != hash {
			return nil, "other hash"
		}
		return p.data, ""
	case <-p.ctx.Done():
		return nil, "not local"
	case <-ctx.Done():
		return nil, "unfinished"
	}
}

// Ask two eligible sources at a time under the block's existing deadline.
// Only the caller writes to the batch. Cancel and drain both readers before
// moving to the next pair or returning, including when a response is invalid.
func pullClosure(ctx context.Context, fetch WitnessFetcher, store witnessHolder, control drctypes.PosControl, peers []peer.ID) error {
	type result struct {
		data []byte
		err  error
	}
	limit := storage.WitnessBound(control.Op)
	var errs []error
	for len(peers) > 0 && ctx.Err() == nil {
		count := min(2, len(peers))
		attempt, cancel := sourcebudget.Attempt(ctx, (len(peers)+1)/2, time.Second)
		results := make(chan result, count)
		for _, id := range peers[:count] {
			go func() {
				data, err := fetch(attempt, control.WitnessHash, []peer.ID{id}, limit)
				if err == nil && (len(data) == 0 || len(data) > limit || sha256.Sum256(data) != control.WitnessHash) {
					err = storage.ErrWitnessUnavailable
				}
				results <- result{data, err}
			}()
		}
		var winner []byte
		for range count {
			r := <-results
			if r.err != nil {
				errs = append(errs, r.err)
			} else if winner == nil && attempt.Err() == nil {
				winner = r.data
				cancel()
			}
		}
		cancel()
		if winner != nil && ctx.Err() == nil {
			return store.StoreWitness(winner)
		}
		peers = peers[count:]
	}
	return errors.Join(storage.ErrWitnessUnavailable, ctx.Err(), errors.Join(errs...))
}
