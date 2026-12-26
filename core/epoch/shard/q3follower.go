package q3shard

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/core/epoch/runtime"
)

// Q3Activator is the runtime a follower activates fetched bundles through.
type Q3Activator interface {
	Activate(ctx context.Context, b q3active.Bundle) error
	ActiveEpoch() uint64
	Activated(epoch uint64) (q3format.Entry, bool)
}

// Q3Follower fetches the activation bundle of the next root epoch from the current roots, then from the old committee's roots, and hands it to
// the shard node's own runtime. The runtime verifies it against the history this node rebuilt from the pinned genesis and installs it through
// the journal; the follower decides nothing about what is valid and trusts nothing a peer serves. The durable record of what was fetched is
// the journal's staged bundle, so a restart resumes through the runtime's recovery and there is no separate directory.
type Q3Follower struct {
	Runtime Q3Activator
	// AnchorEpoch is the epoch the node's pinned genesis trust base is (1).
	AnchorEpoch  uint64
	CurrentRoots []peer.ID
	// OldRoots resolves the committee of an epoch to peer ids, for a bundle the current roots do not serve. May be nil.
	OldRoots func(ctx context.Context, epoch uint64) []peer.ID
	// Mirrors are the non-root holders of activation evidence (active shard validators and archive replicas that serve their staged
	// bundles, see MirrorProvider). May be nil.
	Mirrors func() []peer.ID
	// NonActive reports whether this node is currently a non-active party (a joiner, a syncing replica, an external follower). A
	// non-active node takes activation evidence from mirrors only and never asks a root: roots and old roots are not even dialled. An
	// active node asks the roots first and falls back to the mirrors. Nil means active (the roots-first policy).
	NonActive func() bool
	// IsRoot, when set, names every known root identity (any verified epoch's committee). A non-active node never asks a peer it names,
	// nor a current or old root, even when that identity also appears in the mirror list. May be nil.
	IsRoot func(peer.ID) bool
	// Fetch asks one peer (a root or a mirror) for the bundle of a successor epoch.
	Fetch func(ctx context.Context, root peer.ID, epoch uint64) (q3active.Bundle, error)
	// Retry is the pause between rounds of fetching a bundle no root serves yet; zero is one second.
	Retry time.Duration
	// Local is the explicitly paired loopback root. Remote locators still
	// follow the roots/mirrors policy. Wake hints never authenticate a bundle.
	Local func(context.Context, uint64) (q3active.Bundle, error)
	// Wake signals a change to the retained LocalTip. Only a tip at or past
	// the awaited epoch can interrupt remote discovery.
	Wake     <-chan struct{}
	LocalTip func() uint64
}

var errPairedActivationReady = errors.New("q3 follower: paired root published an activation")

// ErrQ3Unavailable is returned when no source served a bundle the runtime would activate.
var ErrQ3Unavailable = errors.New("q3 follower: no source served an activation the runtime accepts")

func (f *Q3Follower) current() uint64 {
	if e := f.Runtime.ActiveEpoch(); e >= f.AnchorEpoch {
		return e
	}
	return f.AnchorEpoch
}

// activationErrors holds one error of each kind for the requested epoch, even across multiple sweeps.
type activationErrors struct {
	activation error
	delivery   error
}

// activate tries each source in turn until the runtime accepts a bundle and activates epoch.
func (f *Q3Follower) activate(ctx, discovery context.Context, epoch uint64, failures *activationErrors) bool {
	if f.Local != nil {
		bundle, err := f.Local(ctx, epoch)
		if err != nil {
			failures.delivery = err
		} else if err := f.applyActivation(ctx, bundle, epoch); err != nil {
			failures.activation = err
		} else {
			return true
		}
	}
	for _, id := range f.sources(discovery, epoch) {
		if f.current() >= epoch {
			return true
		}
		if discovery.Err() != nil {
			break
		}
		bundle, err := f.Fetch(discovery, id, epoch)
		if f.current() >= epoch {
			return true
		}
		if err != nil {
			failures.delivery = err
			continue
		}
		if err := f.applyActivation(ctx, bundle, epoch); err != nil {
			failures.activation = err
			continue
		}
		return true
	}
	return false
}

func (f *Q3Follower) applyActivation(ctx context.Context, bundle q3active.Bundle, epoch uint64) error {
	if err := f.Runtime.Activate(ctx, bundle); err != nil {
		return err
	}
	if f.Runtime.ActiveEpoch() < epoch {
		return fmt.Errorf("epoch %d is not active after its activation", epoch)
	}
	return nil
}

// awaitEpoch gives the wake reader the lifetime of this epoch's discovery,
// including gaps between peer requests and between retries. The first hint
// covering the awaited epoch pre-empts discovery to check the local root again.
// If that check fails, peers get uninterrupted attempts until the follower
// advances to a new epoch.
func (f *Q3Follower) awaitEpoch(ctx context.Context, epoch uint64, retry time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	discovery := ctx
	if f.Local != nil && f.Wake != nil && f.LocalTip != nil {
		watched, cancel := context.WithCancelCause(ctx)
		discovery = watched
		stopped := make(chan struct{})
		go func() {
			defer close(stopped)
			for {
				select {
				case _, ok := <-f.Wake:
					if !ok {
						return
					}
					if f.LocalTip() >= epoch {
						cancel(errPairedActivationReady)
						return
					}
				case <-watched.Done():
					return
				}
			}
		}()
		defer func() {
			cancel(nil)
			<-stopped
		}()
	}
	var failures activationErrors
	for ctx.Err() == nil {
		if f.current() >= epoch {
			return nil
		}
		if errors.Is(context.Cause(discovery), errPairedActivationReady) {
			discovery = ctx
		}
		if f.activate(ctx, discovery, epoch, &failures) {
			return nil
		}
		if errors.Is(context.Cause(discovery), errPairedActivationReady) {
			continue
		}
		if retry == 0 {
			break
		}
		timer := time.NewTimer(retry)
		select {
		case <-discovery.Done():
		case <-timer.C:
		}
		timer.Stop()
	}
	return errors.Join(ctx.Err(), ErrQ3Unavailable, failures.activation, failures.delivery)
}

// sources is the order in which the bundle of epoch is asked for: mirrors only for a non-active node, roots first then mirrors for an active
// one. A peer is asked at most once per round.
func (f *Q3Follower) sources(ctx context.Context, epoch uint64) []peer.ID {
	var roots []peer.ID
	roots = append(roots, f.CurrentRoots...)
	if f.OldRoots != nil {
		roots = append(roots, f.OldRoots(ctx, epoch-1)...)
	}
	if f.IsRoot != nil {
		// the configured lists are locators that may mix roots and shard peers (a generated node lists both as bootnodes): with authenticated
		// root identities available, only those are roots, and a listed shard peer is a mirror like any other
		authenticated := roots[:0]
		for _, id := range roots {
			if f.IsRoot(id) {
				authenticated = append(authenticated, id)
			}
		}
		roots = authenticated
	}
	nonActive := f.NonActive != nil && f.NonActive()
	var out []peer.ID
	if !nonActive {
		out = append(out, roots...)
	}
	if f.Mirrors != nil {
		out = append(out, f.Mirrors()...)
	}
	// role separation, not just deduplication: for a non-active node a root identity is never a source, whichever list names it. With
	// IsRoot that is every authenticated root identity; without it, every identity the root lists name.
	isRoot := f.IsRoot
	if isRoot == nil {
		listed := make(map[peer.ID]struct{}, len(roots))
		for _, id := range roots {
			listed[id] = struct{}{}
		}
		isRoot = func(id peer.ID) bool { _, ok := listed[id]; return ok }
	}
	seen := make(map[peer.ID]struct{}, len(out))
	unique := make([]peer.ID, 0, len(out))
	for _, id := range out {
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		if nonActive && isRoot(id) {
			continue
		}
		unique = append(unique, id)
	}
	return unique
}

// CatchUp activates every epoch after the current one up to target, each from the first root that serves one the runtime accepts, and fails
// as soon as one cannot be had. It is the restore path: a node with an empty disk rebuilds the whole history from the pinned genesis.
// ErrQ3FollowerConfig is returned when a follower is run without its runtime, its fetch or its anchor epoch.
var ErrQ3FollowerConfig = errors.New("q3 follower: incomplete configuration")

func (f *Q3Follower) CatchUp(ctx context.Context, target uint64) error {
	return f.catchUp(ctx, target, 0)
}

// CatchUpWithRetry waits between failed sweeps of the sources for an epoch until
// the caller's deadline. A certified-base restore uses this for required remote
// history, where a temporarily busy mirror is not evidence that the epoch is missing.
func (f *Q3Follower) CatchUpWithRetry(ctx context.Context, target uint64) error {
	if _, ok := ctx.Deadline(); !ok {
		return fmt.Errorf("%w: catch-up retry requires a deadline", ErrQ3FollowerConfig)
	}
	return f.catchUp(ctx, target, f.retryDelay())
}

func (f *Q3Follower) catchUp(ctx context.Context, target uint64, retry time.Duration) error {
	if f == nil || f.Runtime == nil || f.Fetch == nil || f.AnchorEpoch == 0 {
		return ErrQ3FollowerConfig
	}
	for f.current() < target {
		epoch := f.current() + 1
		if err := f.awaitEpoch(ctx, epoch, retry); err != nil {
			return fmt.Errorf("epoch %d: %w", epoch, err)
		}
	}
	return nil
}

func (f *Q3Follower) retryDelay() time.Duration {
	if f == nil || f.Retry <= 0 {
		return time.Second
	}
	return f.Retry
}

// Run follows the roots for as long as ctx lives: whenever the next epoch's bundle is available it is activated, otherwise the follower
// waits and asks again. It returns nil on cancellation.
func (f *Q3Follower) Run(ctx context.Context) error {
	if f == nil || f.Runtime == nil || f.Fetch == nil || f.AnchorEpoch == 0 {
		return ErrQ3FollowerConfig
	}
	pause := f.retryDelay()
	for ctx.Err() == nil {
		_ = f.awaitEpoch(ctx, f.current()+1, pause)
	}
	return nil
}
