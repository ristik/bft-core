package recordsfeed

import (
	"bytes"
	"context"
	"sync"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/unicitynetwork/bft-core/core/epoch/observation"
	"github.com/unicitynetwork/bft-core/core/rootrecords"
)

// Keep one untrusted page for the first origin after a verified activation.
// The activation binds the frozen parent, but the repeat's cut alone names
// the final tip, including the new closure. Never expose a speculative page
// to Record, the mirror or durable storage.
type epochPreparation struct {
	mu      sync.Mutex
	pending *epochPage
	running bool
}

type epochPage struct {
	epoch  uint64
	parent [32]byte
	scope  context.Context
	cancel context.CancelFunc
	done   chan struct{}
	paired peer.ID
	from   uint64
	batch  []rootrecords.Record
}

// PrepareEpoch starts at most one bounded record request. The scope belongs
// to the installed assignment, not to the activation fetch that installed it.
func (s *Source) PrepareEpoch(scope context.Context, epoch uint64, parent []byte) {
	if len(parent) != 32 || scope.Err() != nil {
		return
	}
	p := &s.preparation
	p.mu.Lock()
	defer p.mu.Unlock()
	if old := p.pending; old != nil {
		if old.epoch >= epoch {
			return
		}
		old.cancel()
		p.pending = nil
	}
	if p.running {
		return
	}
	ctx, cancel := context.WithTimeout(scope, alternateDeadline)
	page := &epochPage{epoch: epoch, parent: [32]byte(parent), scope: scope, cancel: cancel, done: make(chan struct{})}
	p.pending, p.running = page, true
	go func() {
		defer func() {
			cancel()
			p.mu.Lock()
			p.running = false
			close(page.done)
			p.mu.Unlock()
		}()
		sources := s.candidates()
		if len(sources) == 0 || ctx.Err() != nil {
			return
		}
		page.paired = s.pairedRoot()
		page.from, page.batch = s.fetchPage(ctx, sources[0].remote)
	}()
}

func (s *Source) fetchPage(ctx context.Context, remote Remote) (uint64, []rootrecords.Record) {
	s.mu.Lock()
	from := uint64(len(s.log))
	s.mu.Unlock()
	if ctx.Err() != nil {
		return from, nil
	}
	batch, err := remote.Records(ctx, from, MaxBatch)
	if err != nil || len(batch) > MaxBatch || ctx.Err() != nil {
		return from, nil
	}
	// P2PRemote already bounds the wire response. Bound retained payloads
	// independently of the transport, including custom Remote implementations.
	size := 0
	for _, record := range batch {
		size += len(record.Data)
		if size > MaxBatchBytes {
			return from, nil
		}
	}
	return from, batch
}

func (s *Source) takeEpoch(origin observation.RootOriginV2) *epochPage {
	p := &s.preparation
	p.mu.Lock()
	defer p.mu.Unlock()
	page := p.pending
	if page == nil || origin.RootEpoch < page.epoch {
		return nil
	}
	p.pending = nil
	if page.scope.Err() != nil || origin.RootEpoch != page.epoch || !bytes.Equal(origin.IR.BlockHash, page.parent[:]) {
		page.cancel()
		return nil
	}
	return page
}

// The closure may not yet have been available at activation. In that case
// overlap one fresh page with the first cut under the same attempt deadline.
func (s *Source) overlap(ctx context.Context, page *epochPage, remote Remote) *epochPage {
	select {
	case <-page.done:
		if len(page.batch) != 0 || page.paired != s.pairedRoot() || page.scope.Err() != nil {
			return page
		}
	default:
		return page
	}
	ctx, cancel := context.WithTimeout(ctx, alternateDeadline)
	next := &epochPage{scope: page.scope, paired: page.paired, done: make(chan struct{}), cancel: cancel}
	go func() {
		defer cancel()
		defer close(next.done)
		next.from, next.batch = s.fetchPage(ctx, remote)
	}()
	return next
}

func (s *Source) prepared(ctx context.Context, page *epochPage, state rootrecords.State) []rootrecords.Record {
	select {
	case <-page.done:
	case <-page.scope.Done():
		return nil
	case <-ctx.Done():
		return nil
	}
	if page.scope.Err() != nil || page.paired != s.pairedRoot() || state.Count <= page.from ||
		state.Count-page.from > uint64(len(page.batch)) {
		return nil
	}
	return page.batch[:state.Count-page.from]
}
