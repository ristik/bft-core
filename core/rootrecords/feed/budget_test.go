package recordsfeed

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/rootrecords"
)

type budgetOpener struct {
	servers pipeOpener
	calls   []peer.ID
}

func (o *budgetOpener) CreateStream(ctx context.Context, id peer.ID, protocol string) (Stream, error) {
	o.calls = append(o.calls, id)
	if o.servers[id] != nil {
		return o.servers.CreateStream(ctx, id, protocol)
	}
	c, s := net.Pipe()
	go func() {
		defer s.Close()
		_, _ = io.Copy(io.Discard, s)
	}()
	return pipeStream{c}, nil
}

func TestPairedRootFollowsTheAssignmentAndYieldsAfterFailure(t *testing.T) {
	src := NewSource(P2PRemote{Roots: []peer.ID{"a", "b", "c"}})
	var paired peer.ID
	src.PreferRoot(func() peer.ID { return paired })
	order := func() []peer.ID {
		var ids []peer.ID
		for _, c := range src.candidates() {
			ids = append(ids, c.remote.(P2PRemote).Roots[0])
		}
		return ids
	}
	require.Equal(t, []peer.ID{"a", "b", "c"}, order())
	paired = "b"
	require.Equal(t, []peer.ID{"b", "a", "c"}, order())
	paired = "c"
	require.Equal(t, []peer.ID{"c", "a", "b"}, order())
	src.history.Record(src.candidates()[0].id, ErrUnavailable)
	require.Equal(t, []peer.ID{"a", "b", "c"}, order())
}

type delayedCut struct {
	serverFake
	queries atomic.Int32
	delay   time.Duration
}

func (d *delayedCut) ControlCut(key CutKey) (Cut, error) {
	if d.queries.Add(1) == 1 {
		time.Sleep(d.delay)
		return Cut{}, errors.New("waiting for commit")
	}
	return d.serverFake.ControlCut(key)
}

func TestPairedRootRetriesOnlyAnExplicitMiss(t *testing.T) {
	c := buildChain(t, 1)
	cut, origin := c.cutOf(t, 200, 9000)
	next, later := c.cutOf(t, 201, 9001)
	wrong, _ := buildChain(t, 2).cutOf(t, 200, 9000)
	full := serverFake{cuts: map[CutKey]Cut{keyOf(t, origin): cut, keyOf(t, later): next}, records: c.records}
	serve := func(s ServerSource) *Server { return NewServer(s, func(peer.ID) bool { return true }) }
	for _, tc := range []struct {
		name  string
		first *Server
		calls []peer.ID
		next  peer.ID
	}{
		{"late", serve(&delayedCut{serverFake: full}), []peer.ID{"a", "a", "a"}, "a"},
		{"late miss", serve(&delayedCut{serverFake: full, delay: pairedCutBudget + 20*time.Millisecond}), []peer.ID{"a", "b", "b"}, "b"},
		{"absent", serve(serverFake{}), []peer.ID{"a", "a", "b", "b"}, "a"},
		{"wrong", serve(serverFake{cuts: map[CutKey]Cut{keyOf(t, origin): wrong}}), []peer.ID{"a", "b", "b"}, "b"},
		{"silence", nil, []peer.ID{"a", "b", "b"}, "b"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := &budgetOpener{servers: pipeOpener{"a": tc.first, "b": serve(full)}}
			s := NewSource(P2PRemote{Opener: o, Roots: []peer.ID{"b", "a"}})
			s.PreferRoot(func() peer.ID { return "a" })
			ctx, cancel := context.WithTimeout(t.Context(), 2500*time.Millisecond)
			defer cancel()
			start := time.Now()
			cur, err := s.Cursor(ctx, origin)
			require.NoError(t, err)
			require.Equal(t, c.state.Tip, cur.TargetTip)
			require.Equal(t, tc.calls, o.calls)
			if tc.name == "late" {
				require.GreaterOrEqual(t, time.Since(start), pairedCutPause)
			}
			if tc.name == "silence" {
				require.Less(t, time.Since(start), 1400*time.Millisecond)
			}
			o.calls = nil
			_, err = s.Cursor(ctx, later)
			require.NoError(t, err)
			require.Equal(t, tc.next, o.calls[0])
		})
	}
}

func TestOnlyPairedRootKeepsItsPlaceAfterAMiss(t *testing.T) {
	c := buildChain(t, 1)
	cut, origin := c.cutOf(t, 200, 9000)
	serve := func(s ServerSource) *Server { return NewServer(s, func(peer.ID) bool { return true }) }
	o := &budgetOpener{servers: pipeOpener{
		"a": serve(serverFake{}),
		"b": serve(serverFake{}),
		"c": serve(serverFake{cuts: map[CutKey]Cut{keyOf(t, origin): cut}, records: c.records}),
	}}
	s := NewSource(P2PRemote{Opener: o, Roots: []peer.ID{"b", "c", "a"}})
	s.PreferRoot(func() peer.ID { return "a" })
	_, err := s.Cursor(t.Context(), origin)
	require.NoError(t, err)
	require.Equal(t, []peer.ID{"a", "a", "b", "c", "c"}, o.calls)
	ordered := s.candidates()
	require.Equal(t, []peer.ID{"a", "c", "b"}, []peer.ID{ordered[0].peer, ordered[1].peer, ordered[2].peer})
}

func TestPairedRootRetrySharesTheDeadline(t *testing.T) {
	c := buildChain(t, 1)
	_, origin := c.cutOf(t, 200, 9000)
	o := &budgetOpener{servers: pipeOpener{"a": NewServer(serverFake{}, func(peer.ID) bool { return true })}}
	s := NewSource(P2PRemote{Opener: o, Roots: []peer.ID{"a", "b"}})
	s.PreferRoot(func() peer.ID { return "a" })
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Millisecond)
	defer cancel()
	_, err := s.Cursor(ctx, origin)
	require.ErrorIs(t, err, ErrUnavailable)
	require.Equal(t, []peer.ID{"a"}, o.calls)
	require.Equal(t, "a", string(s.candidates()[0].peer))
}

type silentRetry struct {
	Remote
	calls int
}

func (s *silentRetry) Cut(ctx context.Context, _ CutKey) (Cut, error) {
	s.calls++
	if s.calls == 1 {
		return Cut{}, errNotHeld
	}
	<-ctx.Done()
	return Cut{}, ctx.Err()
}

func TestPairedRootRetryHasItsOwnCap(t *testing.T) {
	remote := &silentRetry{}
	s := NewSource(remote)
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	start := time.Now()
	_, err, prompt := s.fetchCut(ctx, candidate{paired: true, remote: remote}, CutKey{})
	require.ErrorIs(t, err, errNotHeld)
	require.True(t, prompt)
	require.GreaterOrEqual(t, time.Since(start), pairedCutBudget)
	require.NoError(t, ctx.Err())
	require.Equal(t, 2, remote.calls)
	require.Less(t, time.Since(start), 600*time.Millisecond)
}

func TestCutRefusalsAreBoundedDebugLogs(t *testing.T) {
	c := buildChain(t, 1)
	_, origin := c.cutOf(t, 200, 9000)
	var serverLog, clientLog bytes.Buffer
	logger := func(out *bytes.Buffer) *slog.Logger {
		return slog.New(slog.NewTextHandler(out, &slog.HandlerOptions{Level: slog.LevelDebug}))
	}
	server := NewServer(serverFake{}, func(peer.ID) bool { return true }).WithLogger(logger(&serverLog))
	s := NewSource(P2PRemote{Opener: pipeOpener{"root": server}, Roots: []peer.ID{"root"}}).WithLogger(logger(&clientLog))
	for range 20 {
		_, err := s.Cursor(t.Context(), origin)
		require.ErrorIs(t, err, ErrUnavailable)
		require.ErrorIs(t, err, errNotHeld)
	}
	for _, out := range []*bytes.Buffer{&serverLog, &clientLog} {
		require.Contains(t, out.String(), "level=DEBUG")
		require.Contains(t, out.String(), "round=200")
		require.Less(t, bytes.Count(out.Bytes(), []byte("level=DEBUG")), 20)
	}
	require.Contains(t, serverLog.String(), peer.ID("shard").String())
	require.Contains(t, serverLog.String(), "pruned")
	require.Contains(t, clientLog.String(), peer.ID("root").String())
	require.Contains(t, clientLog.String(), "does not hold the cut")
}

func TestCursorSharesBindingTime(t *testing.T) {
	chain := buildChain(t, 2)
	cut, origin := chain.cutOf(t, 200, 9000)
	next, later := chain.cutOf(t, 201, 9001)
	o := &budgetOpener{servers: pipeOpener{"b": NewServer(serverFake{
		cuts: map[CutKey]Cut{keyOf(t, origin): cut, keyOf(t, later): next}, records: chain.records,
	}, func(peer.ID) bool { return true })}}
	src := NewSource(RoleRemote{Opener: o, Roots: []peer.ID{"a"}}, RoleRemote{Opener: o, Roots: []peer.ID{"b"}})
	ctx, cancel := context.WithTimeout(t.Context(), 2500*time.Millisecond)
	defer cancel()
	start := time.Now()
	cursor, err := src.Cursor(ctx, origin)
	elapsed := time.Since(start)
	t.Logf("binding lookup %v", elapsed)
	require.NoError(t, err)
	require.Less(t, elapsed, 1500*time.Millisecond)
	require.EqualValues(t, 3, cursor.TargetCount)
	_, err = src.Record(2)
	require.NoError(t, err)
	o.calls = nil
	_, err = src.Cursor(ctx, later)
	require.NoError(t, err)
	require.Equal(t, []peer.ID{"b"}, o.calls)
}

type waitingRecords struct{ *fakeRemote }

func (r waitingRecords) Records(ctx context.Context, _ uint64, _ int) ([]rootrecords.Record, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestCursorSharesTimeForRecords(t *testing.T) {
	c := buildChain(t, 2)
	cut, origin := c.cutOf(t, 200, 9000)
	good := &fakeRemote{cut: cut, records: c.records}
	bad := &fakeRemote{cut: cut, records: c.records, tamper: func(_ uint64, batch []rootrecords.Record) []rootrecords.Record {
		batch[0].ClosedEpoch++
		return batch
	}}
	src := NewSource(bad, waitingRecords{&fakeRemote{cut: cut}}, good)
	ctx, cancel := context.WithTimeout(t.Context(), 2500*time.Millisecond)
	defer cancel()
	cur, err := src.Cursor(ctx, origin)
	require.NoError(t, err)
	require.EqualValues(t, 3, cur.TargetCount)
	require.Equal(t, []CutKey{keyOf(t, origin)}, bad.askedFor)
	require.Empty(t, good.askedFor, "a verified cut already authenticates the target tip")
	require.Equal(t, 1, good.calls)
	got, err := src.Record(0)
	require.NoError(t, err)
	require.Equal(t, c.records[0], got)
}

func TestCursorChecksEachAnswerWithinOneTransport(t *testing.T) {
	c := buildChain(t, 2)
	cut, origin := c.cutOf(t, 200, 9000)
	key := keyOf(t, origin)
	other, _ := buildChain(t, 3).cutOf(t, 200, 9000)
	serve := func(cut Cut) *Server {
		return NewServer(serverFake{cuts: map[CutKey]Cut{key: cut}, records: c.records}, func(peer.ID) bool { return true })
	}
	o := &budgetOpener{servers: pipeOpener{"a": serve(other), "d": serve(cut)}}
	src := NewSource(P2PRemote{Opener: o, Roots: []peer.ID{"a", "b", "c", "d"}})
	ctx, cancel := context.WithTimeout(t.Context(), 2500*time.Millisecond)
	defer cancel()
	cur, err := src.Cursor(ctx, origin)
	require.NoError(t, err)
	require.Equal(t, c.state.Tip, cur.TargetTip)
	require.Equal(t, []peer.ID{"a", "b", "c", "d", "d"}, o.calls)
	stored, err := src.ControlCut(key)
	require.NoError(t, err)
	require.Equal(t, cut, stored)
}

func TestCursorSharesTimeWithPrefetchedCut(t *testing.T) {
	c := buildChain(t, 2)
	cut, origin := c.cutOf(t, 200, 9000)
	src := NewSource(waitingRecords{&fakeRemote{cut: cut}}, &fakeRemote{cut: cut, records: c.records})
	end := src.Prefetch(t.Context(), []CutKey{keyOf(t, origin)})
	defer end()
	ctx, cancel := context.WithTimeout(t.Context(), 2500*time.Millisecond)
	defer cancel()
	cur, err := src.Cursor(ctx, origin)
	require.NoError(t, err)
	require.Equal(t, c.state.Tip, cur.TargetTip)
}

func TestPrefetchSharesTimeAmongSources(t *testing.T) {
	c := buildChain(t, 2)
	cut, origin := c.cutOf(t, 200, 9000)
	first := &slowRemote{rtt: time.Hour}
	second := &slowRemote{cut: cut, records: c.records}
	src := NewSource(first, second)
	ctx, cancel := context.WithTimeout(t.Context(), 2500*time.Millisecond)
	defer cancel()
	end := src.Prefetch(ctx, []CutKey{keyOf(t, origin)})
	defer end()
	cur, err := src.Cursor(ctx, origin)
	require.NoError(t, err)
	require.Equal(t, c.state.Tip, cur.TargetTip)
	require.EqualValues(t, 1, first.cuts.Load())
	require.EqualValues(t, 1, second.cuts.Load())
}

func TestCursorWithSixteenSources(t *testing.T) {
	for _, tc := range []struct {
		name   string
		silent int
		calls  int
	}{
		{"all available", 0, 1},
		{"five delayed", 5, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := chain{state: rootrecords.NewState(1, 1)}
			cut, origin := c.cutOf(t, 10, 100)
			sources := make([]Remote, 16)
			for i := range sources {
				// Opening the stream and exchanging the request each take one round trip.
				rtt := 2 * 250 * time.Millisecond
				if i < tc.silent {
					rtt = time.Hour
				}
				sources[i] = &slowRemote{cut: cut, rtt: rtt}
			}
			src := NewSource(sources...)
			for call := 1; call <= tc.calls; call++ {
				ctx, cancel := context.WithTimeout(t.Context(), 2500*time.Millisecond)
				cur, err := src.Cursor(ctx, origin)
				cancel()
				if call < tc.calls {
					require.ErrorIs(t, err, ErrUnavailable)
					continue
				}
				require.NoError(t, err)
				require.Zero(t, cur.TargetCount)
			}
			for i, source := range sources {
				calls := source.(*slowRemote).cuts.Load()
				if i <= tc.silent {
					require.EqualValues(t, 1, calls)
				} else {
					require.Zero(t, calls)
				}
			}
		})
	}
}
