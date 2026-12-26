package q3delivery

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"strconv"
	"testing"
	"testing/synctest"
	"time"

	libp2pnetwork "github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/peerstore"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/epoch/runtime"
	"github.com/unicitynetwork/bft-core/core/network"
	testpeer "github.com/unicitynetwork/bft-core/internal/testutils/peer"
	"github.com/unicitynetwork/bft-core/internal/testutils/q3fixture"
)

type fakeProvider struct {
	bundle q3active.Bundle
	err    error
	asked  []uint64
}

func (p *fakeProvider) Q3Bundle(_ context.Context, epoch uint64) (q3active.Bundle, error) {
	p.asked = append(p.asked, epoch)
	return p.bundle, p.err
}

// serveOnce runs one Serve against a client exchange over an in-memory duplex and returns the client's result.
func serveOnce(t *testing.T, s *Server, epoch uint64) (q3active.Bundle, error) {
	t.Helper()
	cr, sw := io.Pipe()
	sr, cw := io.Pipe()
	done := make(chan error, 1)
	go func() {
		err := s.Serve(context.Background(), struct {
			io.Reader
			io.Writer
		}{sr, sw})
		_ = sw.Close()
		done <- err
	}()
	b, err := exchange(struct {
		io.Reader
		io.Writer
	}{cr, cw}, epoch)
	_ = cw.Close()
	<-done
	return b, err
}

func TestAnActivationBundleIsServedAndFetchedByteForByte(t *testing.T) {
	f := q3fixture.New(t, q3fixture.Options{Assignment: true})
	bundle := q3active.Bundle{Envelope: f.EnvelopeBytes, Snapshot: f.Snapshot, Candidate: f.Candidate}
	p := &fakeProvider{bundle: bundle}
	s, err := NewServer(p)
	require.NoError(t, err)

	got, err := serveOnce(t, s, f.Claim.Epoch)
	require.NoError(t, err)
	want, err := q3active.EncodeBundle(bundle)
	require.NoError(t, err)
	have, err := q3active.EncodeBundle(got)
	require.NoError(t, err)
	require.Equal(t, want, have)
	require.Equal(t, []uint64{f.Claim.Epoch}, p.asked)
}

func TestTheExchangeRefusesEachWrongThingAndAsksNoProviderForABadEpoch(t *testing.T) {
	f := q3fixture.New(t, q3fixture.Options{})
	good := q3active.Bundle{Envelope: f.EnvelopeBytes, Snapshot: f.Snapshot}

	p := &fakeProvider{bundle: good}
	s, _ := NewServer(p)
	_, err := serveOnce(t, s, 1)
	require.ErrorIs(t, err, ErrBundle, "epoch 1 is not a successor")
	require.Empty(t, p.asked, "an invalid epoch never reaches the provider")

	_, err = serveOnce(t, s, f.Claim.Epoch+1)
	require.ErrorIs(t, err, ErrBundle, "a provider that serves another epoch's bundle")

	p = &fakeProvider{err: errors.New("not committed here")}
	s, _ = NewServer(p)
	_, err = serveOnce(t, s, f.Claim.Epoch)
	require.ErrorIs(t, err, ErrBundle)
	require.Contains(t, err.Error(), "activation unavailable")

	p = &fakeProvider{bundle: q3active.Bundle{Envelope: []byte("garbage"), Snapshot: f.Snapshot}}
	s, _ = NewServer(p)
	_, err = serveOnce(t, s, f.Claim.Epoch)
	require.ErrorIs(t, err, ErrBundle, "a bundle that does not decode is never served")

	_, err = NewServer(nil)
	require.Error(t, err)
}

func TestServerBoundsOnePeersConcurrentRequests(t *testing.T) {
	s, err := NewServer(&fakeProvider{err: errors.New("none")})
	require.NoError(t, err)
	a, b := peer.ID("a"), peer.ID("b")
	for range maxPerPeer {
		require.True(t, s.reservePeer(a))
	}
	require.False(t, s.reservePeer(a), "one peer cannot hold more than its share")
	require.True(t, s.reservePeer(b), "another peer is still served")
	s.releasePeer(a)
	require.True(t, s.reservePeer(a))
}

type fixedProvider struct{ bundle q3active.Bundle }

func (p fixedProvider) Q3Bundle(context.Context, uint64) (q3active.Bundle, error) {
	return p.bundle, nil
}

// A peer that opens every stream it can and withholds its request frames does not stop a second peer from obtaining a staged bundle,
// and its stalled streams are released at the short header deadline, not the request deadline.
func TestOneStalledPeerCannotBlockAnother(t *testing.T) {
	f := q3fixture.New(t, q3fixture.Options{Assignment: true})
	s, err := NewServer(fixedProvider{q3active.Bundle{Envelope: f.EnvelopeBytes, Snapshot: f.Snapshot, Candidate: f.Candidate}})
	require.NoError(t, err)
	server := testpeer.CreatePeer(t, testpeer.CreatePeerConfiguration(t))
	s.Register(server)
	stalled := testpeer.CreatePeer(t, testpeer.CreatePeerConfiguration(t))
	honest := testpeer.CreatePeer(t, testpeer.CreatePeerConfiguration(t))
	for _, c := range []*network.Peer{stalled, honest} {
		c.Network().Peerstore().AddAddrs(server.ID(), server.MultiAddresses(), peerstore.PermanentAddrTTL)
	}
	ctx := context.Background()
	var held []libp2pnetwork.Stream
	for range maxConcurrent {
		st, err := stalled.CreateStream(ctx, server.ID(), Protocol)
		require.NoError(t, err)
		_, _ = st.Write([]byte{0}) // opens the stream on the server, never completes a frame
		held = append(held, st)
	}
	t.Cleanup(func() {
		for _, st := range held {
			_ = st.Reset()
		}
	})
	time.Sleep(200 * time.Millisecond)
	s.mu.Lock()
	require.LessOrEqual(t, s.perPeer[stalled.ID()], maxPerPeer, "the stalled peer holds at most its share")
	s.mu.Unlock()

	started := time.Now()
	got, err := Request(ctx, honest, server.ID(), f.Claim.Epoch)
	require.NoError(t, err)
	require.Equal(t, f.Candidate, got.Candidate)
	require.Less(t, time.Since(started), headerDeadline, "served at once, not after the stalled peer's streams expire")

	require.Eventually(t, func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.perPeer[stalled.ID()] == 0
	}, requestDeadline/2, 50*time.Millisecond, "withheld requests are dropped at the header deadline")
}

// Each peer has a request budget: a burst, then a steady rate, independent of other peers.
func TestEachPeerHasARateBudget(t *testing.T) {
	s, err := NewServer(&fakeProvider{err: errors.New("none")})
	require.NoError(t, err)
	now := time.Unix(1000, 0)
	s.now = func() time.Time { return now }
	a, b := peer.ID("a"), peer.ID("b")
	for range perPeerBurst {
		require.True(t, s.reservePeer(a))
		s.releasePeer(a)
	}
	require.False(t, s.reservePeer(a), "the burst is spent")
	require.True(t, s.reservePeer(b), "another peer has its own budget")
	now = now.Add(time.Second)
	require.True(t, s.reservePeer(a), "the budget refills at its rate")
}

// A cancelled request (an install that gives up, #1081 review) ends at once, not at the request deadline: the stream is reset when the
// context ends, and a root that never answers cannot hold the requester.
func TestACancelledRequestEndsAtOnce(t *testing.T) {
	server := testpeer.CreatePeer(t, testpeer.CreatePeerConfiguration(t))
	server.RegisterProtocolHandler(Protocol, func(s libp2pnetwork.Stream) {
		_, _ = io.Copy(io.Discard, s) // reads the request and never answers
	})
	client := testpeer.CreatePeer(t, testpeer.CreatePeerConfiguration(t))
	client.Network().Peerstore().AddAddrs(server.ID(), server.MultiAddresses(), peerstore.PermanentAddrTTL)
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(200*time.Millisecond, cancel)
	started := time.Now()
	_, err := Request(ctx, client, server.ID(), 2)
	require.Error(t, err)
	require.Less(t, time.Since(started), 3*time.Second, "not the %s request deadline", requestDeadline)
}

// A refusal must leave a trace on the serving side: the requester only ever sees the protocol's constant answer, so without this the
// field cannot tell "not yet" from "never" (ristik/bft-core#1611).
func TestARefusalLogsTheProviderErrorWithEpochAndRequester(t *testing.T) {
	f := q3fixture.New(t, q3fixture.Options{})
	var buf bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn}))
	providerErr := errors.New("the old tip of this root no longer holds the handoff")
	s, err := NewServer(&fakeProvider{err: providerErr})
	require.NoError(t, err)

	cr, sw := io.Pipe()
	sr, cw := io.Pipe()
	requester := peer.ID("12D3KooWTestRequester")
	done := make(chan error, 1)
	go func() {
		done <- s.WithLogger(log).serveFor(context.Background(), struct {
			io.Reader
			io.Writer
		}{sr, sw}, requester)
		_ = sw.Close()
	}()
	_, err = exchange(struct {
		io.Reader
		io.Writer
	}{cr, cw}, f.Claim.Epoch)
	_ = cw.Close()
	<-done

	require.ErrorIs(t, err, ErrBundle)
	require.Contains(t, err.Error(), "activation unavailable", "the requester's answer stays the constant one")
	line := buf.String()
	require.Contains(t, line, `"level":"WARN"`)
	require.Contains(t, line, "no activation bundle of the epoch to serve")
	require.Contains(t, line, `"epoch":`+strconv.FormatUint(f.Claim.Epoch, 10))
	require.Contains(t, line, `"requester":"`+requester.String()+`"`)
	require.Contains(t, line, providerErr.Error(), "the provider's own reason is what the field needs")
}

func TestUncommittedActivationPollIsDebugOnly(t *testing.T) {
	s, err := NewServer(&fakeProvider{err: errors.Join(ErrNotYetCommitted, errors.New("no handoff"))})
	require.NoError(t, err)
	var buf bytes.Buffer
	for _, level := range []slog.Level{slog.LevelInfo, slog.LevelDebug} {
		s.WithLogger(slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: level})))
		_, err := serveOnce(t, s, 2)
		require.ErrorIs(t, err, ErrBundle)
		require.Contains(t, err.Error(), "activation unavailable")
		require.NotErrorIs(t, err, ErrNotRetained)
		if level == slog.LevelInfo {
			require.Empty(t, buf.String())
		}
	}
	require.Contains(t, buf.String(), `"level":"DEBUG"`)
	require.Contains(t, buf.String(), `"epoch":2`)
	require.Contains(t, buf.String(), "no handoff")
}

func TestMissingActivationSlowsOnlyThatPeersRequests(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		missing, err := NewServer(&fakeProvider{err: errors.Join(ErrNotRetained, errors.New("private detail"))})
		require.NoError(t, err)
		pending, err := NewServer(&fakeProvider{err: ErrNotYetCommitted})
		require.NoError(t, err)
		var log bytes.Buffer
		calls := map[peer.ID]int{}
		fetch := retryMissing(slog.New(slog.NewTextHandler(&log, nil)), nil, func(_ context.Context, _ Host, id peer.ID, epoch uint64) (q3active.Bundle, error) {
			calls[id]++
			if id == "pending" {
				return serveOnce(t, pending, epoch)
			}
			return serveOnce(t, missing, epoch)
		})
		for i, delay := range []int{2, 4, 8, 16, 32, 60, 60} {
			for second := range delay {
				_, err := fetch(t.Context(), "missing", 2)
				require.ErrorIs(t, err, ErrNotRetained)
				require.NotContains(t, err.Error(), "private detail")
				require.Equal(t, i+1, calls["missing"])
				if second == 0 {
					require.ErrorIs(t, err, ErrBundle)
				}
				_, err = fetch(t.Context(), "pending", 2)
				require.NotErrorIs(t, err, ErrNotRetained)
				time.Sleep(time.Second)
			}
		}
		require.Equal(t, 182, calls["pending"])
		require.Equal(t, 1, bytes.Count(log.Bytes(), []byte("level=WARN")))
		_, err = fetch(t.Context(), "missing", 2)
		require.ErrorIs(t, err, ErrNotRetained)
		require.Equal(t, 8, calls["missing"])
		_, err = fetch(t.Context(), "missing", 3)
		require.ErrorIs(t, err, ErrNotRetained)
		require.Equal(t, 9, calls["missing"], "a new epoch is due immediately")
	})
}
