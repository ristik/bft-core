package recordsfeed

import (
	"context"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/rootrecords"
)

func waitPage(t *testing.T, s *Source) {
	t.Helper()
	s.preparation.mu.Lock()
	page := s.preparation.pending
	s.preparation.mu.Unlock()
	require.NotNil(t, page)
	select {
	case <-page.done:
	case <-time.After(time.Second):
		t.Fatal("record preparation did not finish")
	}
}

func TestEpochPageNeedsFinalCutAndExactTip(t *testing.T) {
	c := buildChain(t, 2)
	cut, origin := c.cutOf(t, 200, 9000)
	origin.IR.BlockHash = make([]byte, 32)
	for _, mode := range []string{"valid", "bad cut", "wrong tip", "broken link", "wrong closed epoch", "short", "extra"} {
		t.Run(mode, func(t *testing.T) {
			r := &fakeRemote{cut: cut, records: c.records}
			switch mode {
			case "bad cut":
				r.cut, _ = buildChain(t, 1).cutOf(t, 200, 9000)
			case "wrong tip":
				r.records = buildChain(t, 3).records
				r.records[2].UCTime++
				last := &r.records[2]
				last.ID = rootrecords.RecordID(last.Index, last.Predecessor, last.Kind, last.Progress, last.UCTime, last.Data)
			case "broken link":
				r.tamper = func(_ uint64, b []rootrecords.Record) []rootrecords.Record {
					b[1].Predecessor[0]++
					return b
				}
			case "wrong closed epoch":
				r.tamper = func(_ uint64, b []rootrecords.Record) []rootrecords.Record {
					b[0].ClosedEpoch++
					return b
				}
			case "short":
				r.records = c.records[:2]
			case "extra":
				r.records = buildChain(t, 3).records
			}
			s := NewSource(r)
			s.PrepareEpoch(t.Context(), origin.RootEpoch, origin.IR.BlockHash)
			waitPage(t, s)
			_, err := s.Record(0)
			require.ErrorIs(t, err, ErrUnavailable)
			_, err = s.Records(0, MaxBatch)
			require.ErrorIs(t, err, ErrUnavailable)
			r.records, r.tamper = c.records, nil
			cursor, err := s.Cursor(t.Context(), origin)
			if mode == "bad cut" {
				require.ErrorIs(t, err, ErrAuth)
				_, err = s.Record(0)
				require.ErrorIs(t, err, ErrUnavailable)
				return
			}
			require.NoError(t, err)
			require.Equal(t, c.state.Tip, cursor.TargetTip)
			got, err := s.Records(0, MaxBatch)
			require.NoError(t, err)
			require.Equal(t, c.records, got)
			if mode == "valid" || mode == "extra" {
				require.Equal(t, 1, r.calls)
			} else {
				require.Equal(t, 2, r.calls)
			}
		})
	}
}

func TestEpochPageDiscardedOnChange(t *testing.T) {
	c := buildChain(t, 1)
	cut, origin := c.cutOf(t, 200, 9000)
	origin.IR.BlockHash = make([]byte, 32)
	for _, change := range []string{"parent", "epoch", "assignment", "pair"} {
		t.Run(change, func(t *testing.T) {
			r := &fakeRemote{cut: cut, records: c.records}
			s := NewSource(r)
			pair := peer.ID("a")
			s.PreferRoot(func() peer.ID { return pair })
			scope, cancel := context.WithCancel(t.Context())
			defer cancel()
			s.PrepareEpoch(scope, origin.RootEpoch, origin.IR.BlockHash)
			waitPage(t, s)
			switch change {
			case "parent":
				origin.IR.BlockHash[0]++
			case "epoch":
				s.PrepareEpoch(scope, origin.RootEpoch+1, origin.IR.BlockHash)
				waitPage(t, s)
			case "assignment":
				cancel()
			case "pair":
				pair = "b"
			}
			seen := r.calls
			_, err := s.Cursor(t.Context(), origin)
			require.NoError(t, err)
			require.Equal(t, seen+1, r.calls)
		})
	}
}

type overlapRemote struct {
	fakeRemote
	started chan struct{}
}

func (r *overlapRemote) Cut(ctx context.Context, key CutKey) (Cut, error) {
	select {
	case <-r.started:
		return r.fakeRemote.Cut(ctx, key)
	case <-ctx.Done():
		return Cut{}, ctx.Err()
	}
}

func (r *overlapRemote) Records(ctx context.Context, from uint64, max int) ([]rootrecords.Record, error) {
	if r.calls == 0 {
		r.calls++
		return nil, ErrUnavailable
	}
	close(r.started)
	return r.fakeRemote.Records(ctx, from, max)
}

func TestEpochPageOverlapsFirstCutAfterEmptyReply(t *testing.T) {
	c := buildChain(t, 1)
	cut, origin := c.cutOf(t, 200, 9000)
	origin.IR.BlockHash = make([]byte, 32)
	r := &overlapRemote{fakeRemote: fakeRemote{cut: cut, records: c.records}, started: make(chan struct{})}
	s := NewSource(r)
	s.PrepareEpoch(t.Context(), origin.RootEpoch, origin.IR.BlockHash)
	waitPage(t, s)
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	_, err := s.Cursor(ctx, origin)
	require.NoError(t, err)
	require.Equal(t, 2, r.calls)
}

func TestEpochPageBounded(t *testing.T) {
	for _, batch := range [][]rootrecords.Record{make([]rootrecords.Record, MaxBatch+1), {{Data: make([]byte, MaxBatchBytes+1)}}} {
		r := &fakeRemote{tamper: func(_ uint64, _ []rootrecords.Record) []rootrecords.Record { return batch }, records: batch}
		s := NewSource(r)
		for range 10 {
			s.PrepareEpoch(t.Context(), 2, make([]byte, 32))
		}
		waitPage(t, s)
		require.Empty(t, s.preparation.pending.batch)
		require.Equal(t, 1, r.calls)
	}
}
