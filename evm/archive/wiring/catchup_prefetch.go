package archivewiring

import (
	"bytes"
	"context"

	"github.com/unicitynetwork/bft-core/core/archive"
	"github.com/unicitynetwork/bft-core/core/shardnode"
)

const (
	catchUpAheadBlocks = 64
	catchUpAheadBytes  = 8 << 20
)

// A catch-up stages one page of raw local records. The coordinator owns the
// plan and this handle. The worker publishes its records by closing done.
type prefetchedArchivePage struct {
	plan    *ArchivePlan
	from    shardnode.BlockRef
	cancel  context.CancelFunc
	done    chan struct{}
	records map[[32]byte]*archive.Record
}

// PrefetchPage reads already-retained records while the current page is being
// admitted. It makes no replica requests and does not change durable state.
func (c *CatchUp) PrefetchPage(ctx context.Context, from shardnode.BlockRef, max int) {
	if c.plan == nil || !c.plan.joined || c.Source == nil || c.Source.Local == nil || max <= 0 || ctx.Err() != nil {
		return
	}
	above, ok := c.plan.Remaining(from.Hash)
	if !ok || above == 0 {
		return
	}
	if current := c.prefetched; current != nil {
		select {
		case <-current.done:
		default:
			return // never start a second worker while its predecessor is still reading
		}
	}
	count := min(above, max, catchUpAheadBlocks)
	hashes := append([][32]byte(nil), c.plan.walked[above-count:above]...)
	subject, local := c.Source.Subject, c.Source.Local
	workCtx, cancel := context.WithCancel(ctx)
	from.Hash, from.StateRoot = bytes.Clone(from.Hash), bytes.Clone(from.StateRoot)
	page := &prefetchedArchivePage{plan: c.plan, from: from, cancel: cancel, done: make(chan struct{})}
	c.prefetched = page
	go func() {
		defer close(page.done)
		defer cancel()
		records := readAheadArchiveRecords(workCtx, subject, hashes, local.Get)
		if workCtx.Err() == nil {
			page.records = records
		}
	}()
}

func readAheadArchiveRecords(ctx context.Context, subject archive.Context, hashes [][32]byte, get func(archive.Request) (*archive.Record, error)) map[[32]byte]*archive.Record {
	records := make(map[[32]byte]*archive.Record, len(hashes))
	var bytesRead int
	for i := len(hashes) - 1; i >= 0 && ctx.Err() == nil; i-- {
		hash := hashes[i]
		rec, err := get(archive.Request{Context: subject, BlockHash: hash})
		if err != nil {
			break // the ordered read will try its usual local and replica sources
		}
		bytesRead += retainedArchiveBytes(rec)
		if bytesRead > catchUpAheadBytes {
			break
		}
		records[hash] = rec
	}
	return records
}

func retainedArchiveBytes(r *archive.Record) int {
	// Charge the slice capacities and an allowance for the packed manifest,
	// extension keys and map entries. Get itself bounds the single read.
	size := (64 << 10) + cap(r.Header) + cap(r.Body) + cap(r.CanonicalRootInput) +
		cap(r.OriginalUC) + cap(r.OriginalTR) + cap(r.ResultingUC) + cap(r.ResultingTR) +
		cap(r.Companion) + cap(r.ParentAccounting)
	for _, field := range r.Extensions {
		size += cap(field)
	}
	return size
}

func (c *CatchUp) takePrefetched(from shardnode.BlockRef) map[[32]byte]*archive.Record {
	page := c.prefetched
	if page == nil {
		return nil
	}
	page.cancel()
	select {
	case <-page.done:
		c.prefetched = nil
		if page.plan == c.plan && sameBlockRef(page.from, from) {
			return page.records
		}
	default:
		// Read on demand without waiting for prefetch. Retain the handle until
		// the canceled worker exits so the next page cannot start another one.
	}
	return nil
}
