package archivewiring

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"

	libp2pnetwork "github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/peerstore"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/archive"
	testpeer "github.com/unicitynetwork/bft-core/internal/testutils/peer"
)

func TestArchiveResetLogCountsByPeerAndReason(t *testing.T) {
	events := make(chan slog.Record, 5)
	s := &Server{log: slog.New(resetCaptureHandler{events: events})}
	s.logReset("first", "get", ErrPeerNotAllowed)
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() { s.logReset("first", "get", ErrPeerNotAllowed) })
	}
	wg.Wait()
	s.logReset("first", "put", ErrPeerLimit)
	s.logReset("second", "unknown", ErrPeerNotAllowed)
	require.Len(t, events, 3)
	first := <-events
	first.Attrs(func(a slog.Attr) bool {
		if a.Key == "count" {
			require.Equal(t, uint64(1), a.Value.Uint64())
		}
		return true
	})
	key := resetKey{"first", "not_allowed"}
	now := s.resets.windows[key].last
	count, _ := s.resets.record(now.Add(time.Minute-time.Nanosecond), key, "get")
	require.Zero(t, count)
	count, op := s.resets.record(now.Add(time.Minute), key, "put")
	require.Equal(t, uint64(22), count)
	require.Equal(t, "multiple", op)
}

func TestArchiveResetLogDistinguishesReadAndRequestErrors(t *testing.T) {
	require.Equal(t, "read_error", resetReasonName(errors.Join(ErrHandler, errFrameRead, io.ErrUnexpectedEOF)))
	require.Equal(t, "invalid_request", resetReasonName(errors.Join(ErrHandler, errFrameRead, archive.ErrInvalid)))
	require.Equal(t, "invalid_request", resetReasonName(typedHandlerError(archive.ErrInvalid)))
	require.Equal(t, "handler_error", resetReasonName(ErrHandler))
}

func TestArchiveResetLogKeepsOtherFailuresVisible(t *testing.T) {
	events := make(chan slog.Record, 4)
	s := &Server{log: slog.New(resetCaptureHandler{events: events})}
	remote := &libp2pnetwork.StreamError{Remote: true}
	s.logReset("reader", "get-chain", typedHandlerError(remote))
	s.logReset("reader", "get-chain", typedHandlerError(io.ErrShortWrite))
	s.logReset("other", "get-chain", typedHandlerError(&libp2pnetwork.StreamError{Remote: true, ErrorCode: 1}))
	s.logReset("local", "get-chain", typedHandlerError(&libp2pnetwork.StreamError{}))
	require.Len(t, events, 4)
	require.Equal(t, slog.LevelDebug, (<-events).Level)
	for range 3 {
		require.Equal(t, slog.LevelWarn, (<-events).Level)
	}
}

func TestPublicChainReaderCancelsInFlightResponse(t *testing.T) {
	sender := testpeer.CreatePeer(t, testpeer.CreatePeerConfiguration(t))
	receiver := testpeer.CreatePeer(t, testpeer.CreatePeerConfiguration(t))
	sender.Network().Peerstore().AddAddrs(receiver.ID(), receiver.MultiAddresses(), peerstore.PermanentAddrTTL)
	q, rec := transportFixture()
	store, err := archive.Open(t.TempDir())
	require.NoError(t, err)
	require.NoError(t, store.Put(q, rec))
	s, err := NewServer(store, q.Context, func(context.Context, archive.Request, *archive.Record) error { return nil }, []peer.ID{"validator"}, DefaultLimits())
	require.NoError(t, err)
	require.NoError(t, s.SetPublicReads(Limits{Deadline: 5 * time.Second, Pending: 4, PerPeer: 2}))
	events := make(chan slog.Record, 1)
	s.SetLogger(slog.New(resetCaptureHandler{events: events}))
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	s.ctx = t.Context()
	done := make(chan struct{})
	receiver.RegisterProtocolHandler(ProtocolArchive, func(stream libp2pnetwork.Stream) {
		defer close(done)
		s.SetServes(func(archive.Request, *archive.Record) bool {
			// Wait for the reset to reach the server before it writes the reply.
			cancel()
			var b [1]byte
			_, _ = stream.Read(b[:])
			return true
		})
		s.handle(stream)
	})
	_, err = FetchChain(ctx, sender, receiver.ID(), q, [32]byte{}, 2, DefaultLimits())
	require.ErrorIs(t, err, ErrTransport)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("server did not finish")
	}
	require.Zero(t, s.publicPending)
	require.Len(t, events, 1)
	event := <-events
	require.Equal(t, slog.LevelDebug, event.Level)
	require.Contains(t, s.resets.windows, resetKey{sender.ID(), "remote_reset"})
}

func TestValidatorPutRetriesAfterGlobalLimit(t *testing.T) {
	sender := testpeer.CreatePeer(t, testpeer.CreatePeerConfiguration(t))
	receiver := testpeer.CreatePeer(t, testpeer.CreatePeerConfiguration(t))
	sender.Network().Peerstore().AddAddrs(receiver.ID(), receiver.MultiAddresses(), peerstore.PermanentAddrTTL)
	q, rec := transportFixture()
	store, err := archive.Open(t.TempDir())
	require.NoError(t, err)
	limits := DefaultLimits()
	s, err := NewServer(store, q.Context, func(context.Context, archive.Request, *archive.Record) error { return nil }, []peer.ID{sender.ID()}, limits)
	require.NoError(t, err)
	require.NoError(t, s.SetPublicReads(Limits{Deadline: limits.Deadline, Pending: 4, PerPeer: 2}))
	s.Register(t.Context(), receiver)
	for range limits.Pending {
		require.NoError(t, s.reservePending(sender.ID()))
	}
	err = PutAndReadBack(t.Context(), sender, receiver.ID(), q, rec, limits)
	require.ErrorIs(t, err, ErrPendingLimit)
	var reset *StreamResetError
	require.ErrorAs(t, err, &reset)
	require.Equal(t, "put", reset.Operation)
	require.NoError(t, s.reservePublic(peer.ID("reader")))
	s.leavePublic("reader")
	s.releasePending()
	require.NoError(t, PutAndReadBack(t.Context(), sender, receiver.ID(), q, rec, limits))
	for range limits.Pending - 1 {
		s.releasePending()
	}
}
