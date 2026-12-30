package q3shard

import (
	"context"
	"errors"
	"fmt"

	"github.com/unicitynetwork/bft-core/core/epoch/delivery"
	"github.com/unicitynetwork/bft-core/core/epoch/runtime"
)

// StagedBundles is the part of the shard's q3active.Runtime a mirror serves from: one activation its journal staged, exactly as staged, by an
// indexed read (never a scan of the journal and never under its lock).
type StagedBundles interface {
	StagedBundleAt(ctx context.Context, epoch uint64) (q3active.Bundle, bool, error)
}

// ErrNotMirrored is returned for an epoch this node holds no staged activation of.
var ErrNotMirrored = errors.New("q3 mirror: activation not staged here")

// MirrorProvider serves this shard node's staged activation bundles over q3delivery, so that non-active parties (joiners, syncing replicas,
// external followers) obtain activation evidence from shard nodes and never from roots. It is read-only evidence: the bundle is served as the
// journal staged it, after this node's own verification, and every consumer verifies it again from its own pin. Serving it grants no
// archive-write, journal or consensus access.
type MirrorProvider struct {
	Runtime StagedBundles
}

// Q3Bundle implements q3delivery.Provider.
func (m MirrorProvider) Q3Bundle(ctx context.Context, epoch uint64) (q3active.Bundle, error) {
	if m.Runtime == nil {
		return q3active.Bundle{}, ErrNotMirrored
	}
	b, ok, err := m.Runtime.StagedBundleAt(ctx, epoch)
	if err != nil {
		return q3active.Bundle{}, fmt.Errorf("%w: epoch %d: %v", ErrNotMirrored, epoch, err)
	}
	if !ok {
		return q3active.Bundle{}, fmt.Errorf("%w: %w: epoch %d", ErrNotMirrored, q3delivery.ErrNotYetCommitted, epoch)
	}
	return b, nil
}
