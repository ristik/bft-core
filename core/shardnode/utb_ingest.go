package shardnode

import (
	"context"
	"errors"
	"log/slog"

	"github.com/unicitynetwork/bft-go-base/types"
	"github.com/unicitynetwork/bft-go-base/types/hex"

	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/trustbase/store"
)

// ingestTrustBaseUpdates turns a certification response of the sidecar (version 2) or combined (version 3) protocol into the legacy response every later
// stage handles, after the entries of a version 3 response have been authenticated and appended. Any other message is returned unchanged.
//
// The entries are an authority update independent of the response's status and of its certificate: a valid entry is kept even when the certificate or the
// request's outcome is not accepted, and an invalid one never affects the certificate, which is verified afterwards under this client's own epoch rules
// exactly as a legacy response is. A message that is not a well-formed response of its version (version, bounds) is not read for entries. The partition
// view of either version is consumed by the clients that use it (the aggregator); the shard node ignores it.
func (c *BFTClient) ingestTrustBaseUpdates(ctx context.Context, msg any) any {
	switch m := msg.(type) {
	case *certification.CertificationResponseV2:
		if m == nil {
			return nil
		}
		return m.Legacy()
	case *certification.CertificationResponseV4:
		if c.opts.QualityVerifier == nil || m == nil || m.IsValid() != nil {
			return nil
		}
		c.applyTrustBaseUpdates(ctx, m.TrustBaseUpdates)
		return m.Legacy()
	case *certification.CertificationResponseV3:
		if m == nil {
			return nil
		}
		if err := m.IsValid(); err != nil {
			if c.log != nil {
				c.log.WarnContext(ctx, "dropping invalid version 3 certification response", slog.String("err", err.Error()))
			}
			return m.Legacy() // its certificate is judged by the legacy checks, which refuse it for the same structural reasons
		}
		c.applyTrustBaseUpdates(ctx, m.TrustBaseUpdates)
		return m.Legacy()
	}
	return msg
}

func (c *BFTClient) applyTrustBaseUpdates(ctx context.Context, updates []hex.Bytes) {
	store := c.opts.UTBStore
	if store == nil {
		return
	}
	for _, raw := range updates {
		added, err := store.Append(raw)
		switch {
		case err == nil:
			if added && c.opts.OnTrustBaseEntry != nil {
				if entry, entryErr := store.Entry(store.Tip().Epoch); entryErr == nil {
					c.opts.OnTrustBaseEntry(entry)
				}
			}
		case errors.Is(err, utbstore.ErrBelowBase):
			continue // an older entry than the pinned base: not needed, never a gap
		case errors.Is(err, utbstore.ErrGap):
			if c.log != nil {
				c.log.WarnContext(ctx, "an attached trust-base entry does not directly follow the store's tip: the store is behind or missed entries (on a pinned store the entry epoch may also lie above a history that conflicts with the pin)",
					slog.Uint64("tip", store.Tip().Epoch), slog.Uint64("entry", entryEpoch(raw)))
			}
			if c.opts.OnTrustBaseGap != nil {
				c.opts.OnTrustBaseGap(store.Tip().Epoch, entryEpoch(raw))
			}
			return // the rest follow the gap
		default:
			if c.log != nil {
				c.log.WarnContext(ctx, "dropping an invalid trust-base update", slog.String("err", err.Error()),
					slog.Uint64("tip", store.Tip().Epoch), slog.Uint64("entry", entryEpoch(raw)))
			}
			return // an entry that does not authenticate is not followed by anything the client can use
		}
	}
}

// entryEpoch reads the epoch of an attached entry for diagnostics; 0 when it does not decode.
func entryEpoch(raw []byte) uint64 {
	if e, err := types.DecodeRootTrustBaseV2(raw); err == nil {
		return e.Epoch
	}
	return 0
}
