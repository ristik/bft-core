package recordsfeed

import (
	"context"
	"log/slog"

	"github.com/libp2p/go-libp2p/core/peer"
	"golang.org/x/time/rate"
)

// Bound diagnostics across all peers of one feed, even during catch-up.
type refusalLog struct {
	logger *slog.Logger
	limit  *rate.Limiter
}

func (l *refusalLog) log(message string, peerID peer.ID, key CutKey, reason error) {
	if l.logger == nil || !l.logger.Enabled(context.Background(), slog.LevelDebug) || !l.limit.Allow() {
		return
	}
	l.logger.Debug(message, "peer", peerID.String(), "epoch", key.Epoch, "round", key.Round, "reason", reason)
}

// WithLogger enables bounded refusal diagnostics. Set before serving requests.
func (s *Server) WithLogger(log *slog.Logger) *Server {
	s.refusals = refusalLog{log, rate.NewLimiter(4, 8)}
	return s
}

// WithLogger enables bounded refusal diagnostics. Set before using the source.
func (s *Source) WithLogger(log *slog.Logger) *Source {
	s.refusals = refusalLog{log, rate.NewLimiter(4, 8)}
	return s
}
