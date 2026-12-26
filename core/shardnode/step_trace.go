package shardnode

import (
	"context"
	"log/slog"
	"time"

	"github.com/unicitynetwork/bft-core/core/network"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/steptrace"
)

// The shard node's way from a certificate to the built and sent block is one step (core/steptrace): it is traced from the handling of the
// root's response to the end of the round's work, and logged when it was slow. Its queued time is from the arrival of the response.

// originTimes is a root network that tells when it queued a received message (network.LibP2PNetwork).
type originTimes interface {
	TrackOrigins()
	TakeOriginAt(msg any) (network.MessageOrigin, bool)
}

// takeArrival takes and forgets when a received message was queued; zero when the network does not tell. A network that tracks origins
// keeps one for every message until it is taken, so the client takes it for each it receives.
func (c *BFTClient) takeArrival(msg any) time.Time {
	if times, ok := c.net.(originTimes); ok {
		if o, ok := times.TakeOriginAt(msg); ok {
			return o.At
		}
	}
	return time.Time{}
}

// beginCertificateStep starts the trace of the way from a certificate to the sent block unless ctx carries one already, and returns the
// function that logs it: a no-op for the caller that did not start it.
func beginCertificateStep(ctx context.Context, log *slog.Logger, arrived time.Time, attrs func() []slog.Attr) (context.Context, func()) {
	if steptrace.From(ctx) != nil {
		return ctx, func() {}
	}
	trace := steptrace.Start("certificate", arrived)
	ctx = steptrace.With(ctx, trace)
	return ctx, func() { trace.Log(ctx, log, attrs()...) }
}

// certificateStepAttrs names the certificate a slow step handled. afterActivationMs is how long ago this node saw the root epoch of a
// certificate installed, for the first certificate of that epoch.
func (c *BFTClient) certificateStepAttrs(cr *certification.CertificationResponse) []slog.Attr {
	attrs := []slog.Attr{slog.Uint64("shardRound", cr.UC.GetRoundNumber()), slog.Uint64("rootRound", cr.UC.GetRootRoundNumber()),
		slog.Uint64("rootEpoch", cr.UC.GetRootEpoch())}
	if a := c.activation; !a.since.IsZero() && cr.UC.GetRootEpoch() == a.epoch {
		attrs = append(attrs, slog.Int64("afterActivationMs", time.Since(a.since).Milliseconds()))
	}
	return attrs
}
