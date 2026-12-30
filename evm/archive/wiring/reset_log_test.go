package archivewiring

import (
	"errors"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/archive"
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
