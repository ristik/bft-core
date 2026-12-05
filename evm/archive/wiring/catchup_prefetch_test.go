package archivewiring

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/archive"
	"github.com/unicitynetwork/bft-core/core/shardnode"
)

func TestCatchUpPrefetchRechecksRawRecordsAndFallsBack(t *testing.T) {
	p := newPlanFixture(t, 6)
	p.serve(t, 1, 6)
	c := &CatchUp{Source: p.source}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	top := p.f.entries[5].Candidate.Hash
	joined, _, err := c.Walk(ctx, p.genesis, top, time.Now().Add(8*time.Second))
	require.NoError(t, err)
	require.True(t, joined)
	prefix, _, err := c.Page(ctx, p.genesis, 2)
	require.NoError(t, err)
	last := prefix[1].Block
	from := shardnode.BlockRef{Number: last.Number, Hash: last.Hash, StateRoot: last.StateRoot}
	prefetch := func() *prefetchedArchivePage {
		t.Helper()
		c.PrefetchPage(ctx, from, 2)
		page := c.prefetched
		require.NotNil(t, page)
		select {
		case <-ctx.Done():
			t.Fatal("prefetch did not finish")
		case <-page.done:
		}
		require.Len(t, page.records, 2)
		return page
	}

	prefetch()
	disk := p.source.Local
	replicas := p.source.Replicas
	unavailable, err := archive.Open(t.TempDir())
	require.NoError(t, err)
	p.source.Local, p.source.Replicas = unavailable, nil
	entries, _, err := c.Page(ctx, from, 2)
	require.NoError(t, err, "the only available copies are the staged records")
	require.Len(t, entries, 2)
	require.EqualValues(t, 3, entries[0].Block.Number)
	require.EqualValues(t, 4, entries[1].Block.Number)
	p.source.Local, p.source.Replicas = disk, replicas

	page := prefetch()
	hash := [32]byte(entries[0].Block.Hash)
	page.records[hash].OriginalUC = nil // a prefetched record is only a locator and bytes
	reloaded, _, err := c.Page(ctx, from, 2)
	require.NoError(t, err, "a rejected staged copy falls back to the ordered archive read")
	require.Equal(t, entries, reloaded)

	prefetch()
	wrong := from
	wrong.StateRoot = bytes.Clone(from.StateRoot)
	wrong.StateRoot[0] ^= 1
	require.Nil(t, c.takePrefetched(wrong), "prefetch is scoped to the exact parent state")

	prefetch()
	c.Drop()
	require.Nil(t, c.prefetched)
	require.Nil(t, c.takePrefetched(from))
}

func TestCatchUpPrefetchBoundsBytesAndKeepsOneWorker(t *testing.T) {
	var hashes [catchUpAheadBlocks][32]byte
	for i := range hashes {
		hashes[i][0] = byte(i + 1)
	}
	body := make([]byte, 2<<20)
	reads := 0
	records := readAheadArchiveRecords(t.Context(), archive.Context{}, hashes[:], func(q archive.Request) (*archive.Record, error) {
		reads++
		return &archive.Record{Body: body}, nil
	})
	require.Len(t, records, 3)
	require.Equal(t, 4, reads, "one record at a time is examined until the byte bound")
	require.Contains(t, records, hashes[len(hashes)-1], "the oldest records are read first")

	p := newPlanFixture(t, 3)
	p.serve(t, 1, 3)
	c := &CatchUp{Source: p.source}
	joined, _, err := c.Walk(t.Context(), p.genesis, p.f.entries[2].Candidate.Hash, time.Now().Add(5*time.Second))
	require.NoError(t, err)
	require.True(t, joined)
	workerCtx, cancel := context.WithCancel(t.Context())
	pending := &prefetchedArchivePage{plan: c.plan, from: p.genesis, cancel: cancel, done: make(chan struct{})}
	c.prefetched = pending
	require.Nil(t, c.takePrefetched(p.genesis), "an unfinished worker never blocks an ordered page")
	require.ErrorIs(t, workerCtx.Err(), context.Canceled)
	c.PrefetchPage(t.Context(), p.genesis, 1)
	require.Same(t, pending, c.prefetched, "cancellation cannot start a second worker before the old read ends")
	close(pending.done)
	c.Drop()
	require.Nil(t, c.prefetched)
}
