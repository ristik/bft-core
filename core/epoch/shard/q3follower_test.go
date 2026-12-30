package q3shard

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/epoch/delivery"
	"github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/core/epoch/runtime"
)

type fakeActivator struct {
	mu        sync.Mutex
	active    uint64
	activated []uint64
	refuse    map[string]bool // bundles tagged by their Candidate byte
	stall     bool            // Activate returns nil without advancing
}

func (a *fakeActivator) Activate(_ context.Context, b q3active.Bundle) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.refuse[string(b.Candidate)] {
		return errors.New("refused by the history")
	}
	if a.stall {
		return nil
	}
	a.active++
	a.activated = append(a.activated, a.active)
	return nil
}
func (a *fakeActivator) ActiveEpoch() uint64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.active
}
func (a *fakeActivator) Activated(uint64) (q3format.Entry, bool) { return q3format.Entry{}, false }

func ids(t *testing.T, n int) []peer.ID {
	t.Helper()
	out := make([]peer.ID, n)
	for i := range out {
		out[i] = peer.ID(string(rune('a' + i)))
	}
	return out
}

func TestQ3FollowerActivatesTheFirstBundleTheRuntimeAcceptsAndNeverTrustsAPeer(t *testing.T) {
	roots := ids(t, 3)
	act := &fakeActivator{active: 1, refuse: map[string]bool{"bad": true}}
	var asked []peer.ID
	f := &Q3Follower{Runtime: act, AnchorEpoch: 1, CurrentRoots: roots[:2], OldRoots: func(context.Context, uint64) []peer.ID { return roots[2:] },
		Fetch: func(_ context.Context, id peer.ID, epoch uint64) (q3active.Bundle, error) {
			asked = append(asked, id)
			switch id {
			case roots[0]:
				return q3active.Bundle{}, errors.New("not committed here")
			case roots[1]:
				return q3active.Bundle{Candidate: []byte("bad")}, nil // served, but the history refuses it
			}
			return q3active.Bundle{Candidate: []byte("good")}, nil
		}}
	require.NoError(t, f.CatchUp(context.Background(), 2))
	require.Equal(t, []peer.ID{roots[0], roots[1], roots[2]}, asked, "current roots first, then the old committee's")
	require.Equal(t, []uint64{2}, act.activated)
}

func TestQ3FollowerCatchUpWalksEveryEpochAndFailsOnTheFirstItCannotHave(t *testing.T) {
	roots := ids(t, 1)
	act := &fakeActivator{active: 1}
	f := &Q3Follower{Runtime: act, AnchorEpoch: 1, CurrentRoots: roots,
		Fetch: func(_ context.Context, _ peer.ID, epoch uint64) (q3active.Bundle, error) {
			if epoch > 3 {
				return q3active.Bundle{}, errors.New("not yet")
			}
			return q3active.Bundle{}, nil
		}}
	require.NoError(t, f.CatchUp(context.Background(), 3))
	require.Equal(t, []uint64{2, 3}, act.activated)

	err := f.CatchUp(context.Background(), 4)
	require.ErrorIs(t, err, ErrQ3Unavailable)
	require.Contains(t, err.Error(), "epoch 4")
	require.Equal(t, []uint64{2, 3}, act.activated, "nothing past the epoch that could not be had")

	require.NoError(t, f.CatchUp(context.Background(), 3), "already there: nothing to fetch")
}

func TestQ3FollowerDropsAnEpochInstalledDuringDiscovery(t *testing.T) {
	act := &fakeActivator{active: 1}
	var asked []peer.ID
	f := &Q3Follower{Runtime: act, AnchorEpoch: 1, CurrentRoots: ids(t, 2),
		Fetch: func(ctx context.Context, id peer.ID, epoch uint64) (q3active.Bundle, error) {
			asked = append(asked, id)
			require.EqualValues(t, 2, epoch)
			require.NoError(t, act.Activate(ctx, q3active.Bundle{}))
			return q3active.Bundle{}, nil
		}}
	require.NoError(t, f.CatchUp(t.Context(), 2))
	require.Equal(t, f.CurrentRoots[:1], asked)
	require.Equal(t, []uint64{2}, act.activated, "the late reply must not be installed again")
	require.NoError(t, f.CatchUp(t.Context(), 2))
	require.Len(t, asked, 1)
}

func TestQ3FollowerCatchUpRetriesRefusingMirrorsUntilDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mirrors := ids(t, 2)
		act := &fakeActivator{active: 1}
		refused := errors.New("stream reset by remote")
		started := time.Now()
		var asked []peer.ID
		f := &Q3Follower{Runtime: act, AnchorEpoch: 1, NonActive: func() bool { return true },
			Mirrors: func() []peer.ID { return mirrors },
			Fetch: func(_ context.Context, id peer.ID, epoch uint64) (q3active.Bundle, error) {
				asked = append(asked, id)
				if epoch == 2 && id == mirrors[1] && time.Since(started) >= time.Second {
					return q3active.Bundle{}, nil
				}
				return q3active.Bundle{}, refused
			}}
		ctx, cancel := context.WithTimeout(t.Context(), 2500*time.Millisecond)
		defer cancel()
		require.NoError(t, f.CatchUpWithRetry(ctx, 2))
		require.Equal(t, []peer.ID{mirrors[0], mirrors[1], mirrors[0], mirrors[1]}, asked)
		err := f.CatchUpWithRetry(ctx, 3)
		require.ErrorIs(t, err, context.DeadlineExceeded)
		require.ErrorIs(t, err, refused)
		require.ErrorContains(t, err, "epoch 3")
		require.Equal(t, 2500*time.Millisecond, time.Since(started))
		require.Equal(t, []uint64{2}, act.activated)
	})
}

func TestQ3FollowerCatchUpKeepsActivationRefusalAlongsideDeliveryError(t *testing.T) {
	for _, tc := range []struct {
		name          string
		refuseHistory func(attempt int) bool
	}{
		{"first mirror refuses in every sweep", func(attempt int) bool { return attempt%2 == 0 }},
		{"both mirrors refuse only in the first sweep", func(attempt int) bool { return attempt < 2 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				mirrors := ids(t, 2)
				act := &fakeActivator{active: 1, refuse: map[string]bool{"bad": true}}
				reset := errors.New("stream reset by remote")
				var asked []peer.ID
				f := &Q3Follower{Runtime: act, AnchorEpoch: 1, NonActive: func() bool { return true },
					Mirrors: func() []peer.ID { return mirrors },
					Fetch: func(_ context.Context, id peer.ID, epoch uint64) (q3active.Bundle, error) {
						require.EqualValues(t, 2, epoch)
						attempt := len(asked)
						asked = append(asked, id)
						if tc.refuseHistory(attempt) {
							return q3active.Bundle{Candidate: []byte("bad")}, nil
						}
						return q3active.Bundle{}, reset
					}}
				started := time.Now()
				ctx, cancel := context.WithTimeout(t.Context(), 2500*time.Millisecond)
				defer cancel()
				err := f.CatchUpWithRetry(ctx, 2)
				require.ErrorIs(t, err, ErrQ3Unavailable)
				require.ErrorIs(t, err, context.DeadlineExceeded)
				require.ErrorIs(t, err, reset)
				require.ErrorContains(t, err, "refused by the history")
				require.ErrorContains(t, err, "epoch 2")
				require.Equal(t, []peer.ID{mirrors[0], mirrors[1], mirrors[0], mirrors[1], mirrors[0], mirrors[1]}, asked)
				require.Equal(t, 2500*time.Millisecond, time.Since(started))
				require.EqualValues(t, 1, act.ActiveEpoch())
			})
		})
	}
}

func TestQ3FollowerRefusesAnActivationThatLeavesTheEpochInactive(t *testing.T) {
	act := &fakeActivator{active: 1, stall: true}
	f := &Q3Follower{Runtime: act, AnchorEpoch: 1, CurrentRoots: ids(t, 1),
		Fetch: func(context.Context, peer.ID, uint64) (q3active.Bundle, error) { return q3active.Bundle{}, nil }}
	require.ErrorIs(t, f.CatchUp(context.Background(), 2), ErrQ3Unavailable)
}

func TestQ3FollowerRunWaitsForTheNextBundleAndStopsOnCancel(t *testing.T) {
	act := &fakeActivator{active: 1}
	var mu sync.Mutex
	available := false
	f := &Q3Follower{Runtime: act, AnchorEpoch: 1, CurrentRoots: ids(t, 1), Retry: 5 * time.Millisecond,
		Fetch: func(_ context.Context, _ peer.ID, epoch uint64) (q3active.Bundle, error) {
			mu.Lock()
			defer mu.Unlock()
			if epoch == 2 && available {
				return q3active.Bundle{}, nil
			}
			return q3active.Bundle{}, errors.New("not committed yet")
		}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- f.Run(ctx) }()
	time.Sleep(30 * time.Millisecond)
	require.EqualValues(t, 1, act.ActiveEpoch(), "nothing is activated before a root serves it")
	mu.Lock()
	available = true
	mu.Unlock()
	require.Eventually(t, func() bool { return act.ActiveEpoch() == 2 }, time.Second, 5*time.Millisecond)
	cancel()
	require.NoError(t, <-done)

	require.ErrorIs(t, (*Q3Follower)(nil).CatchUp(context.Background(), 2), ErrQ3FollowerConfig)
	require.ErrorIs(t, (&Q3Follower{Runtime: act}).Run(context.Background()), ErrQ3FollowerConfig)
}

// A non-active node (joiner, syncing replica, external follower) takes activation evidence from mirrors only: a root is never dialled, even
// when every mirror fails. This is the transport boundary: Fetch is the only way the follower reaches a peer.
func TestQ3FollowerNonActiveNeverAsksARoot(t *testing.T) {
	all := ids(t, 5)
	roots, old, mirrors := all[:2], all[2:3], all[3:]
	isRoot := map[peer.ID]bool{roots[0]: true, roots[1]: true, old[0]: true}
	act := &fakeActivator{active: 1, refuse: map[string]bool{"forged": true}}
	var asked []peer.ID
	f := &Q3Follower{Runtime: act, AnchorEpoch: 1, CurrentRoots: roots, OldRoots: func(context.Context, uint64) []peer.ID { return old },
		Mirrors: func() []peer.ID { return mirrors }, NonActive: func() bool { return true },
		Fetch: func(_ context.Context, id peer.ID, epoch uint64) (q3active.Bundle, error) {
			require.False(t, isRoot[id], "a non-active node dialled root %s", id)
			asked = append(asked, id)
			if id == mirrors[0] {
				return q3active.Bundle{Candidate: []byte("forged")}, nil // a mirror serving bytes the history refuses
			}
			return q3active.Bundle{Candidate: []byte("good")}, nil
		}}
	require.NoError(t, f.CatchUp(context.Background(), 2))
	require.Equal(t, []peer.ID{mirrors[0], mirrors[1]}, asked, "a refused mirror is followed by the next mirror")
	require.Equal(t, []uint64{2}, act.activated)

	// every mirror unavailable: the follower fails rather than falling back to a root
	asked = nil
	f.Fetch = func(_ context.Context, id peer.ID, _ uint64) (q3active.Bundle, error) {
		require.False(t, isRoot[id], "a non-active node dialled root %s", id)
		asked = append(asked, id)
		return q3active.Bundle{}, errors.New("not staged here")
	}
	err := f.CatchUp(context.Background(), 3)
	require.ErrorIs(t, err, ErrQ3Unavailable)
	require.Equal(t, mirrors, asked)
}

// An active node asks the roots first (the fastest path), then the old committee, then the mirrors as backup; each peer once per round.
func TestQ3FollowerActiveAsksRootsThenMirrors(t *testing.T) {
	all := ids(t, 4)
	roots, mirrors := all[:2], all[2:]
	act := &fakeActivator{active: 1}
	var asked []peer.ID
	f := &Q3Follower{Runtime: act, AnchorEpoch: 1, CurrentRoots: roots,
		Mirrors:   func() []peer.ID { return append([]peer.ID{roots[1]}, mirrors...) }, // a peer listed twice is asked once
		NonActive: func() bool { return false },
		Fetch: func(_ context.Context, id peer.ID, _ uint64) (q3active.Bundle, error) {
			asked = append(asked, id)
			if id != mirrors[1] {
				return q3active.Bundle{}, errors.New("unavailable")
			}
			return q3active.Bundle{Candidate: []byte("good")}, nil
		}}
	require.NoError(t, f.CatchUp(context.Background(), 2))
	require.Equal(t, []peer.ID{roots[0], roots[1], mirrors[0], mirrors[1]}, asked)
}

type stagedRuntime map[uint64]q3active.Bundle

func (s stagedRuntime) StagedBundleAt(_ context.Context, epoch uint64) (q3active.Bundle, bool, error) {
	b, ok := s[epoch]
	return b, ok, nil
}

type failedStagedRead struct{}

func (failedStagedRead) StagedBundleAt(context.Context, uint64) (q3active.Bundle, bool, error) {
	return q3active.Bundle{}, false, errors.New("journal read failed")
}

func TestMirrorProviderServesOnlyStagedActivations(t *testing.T) {
	staged := q3active.Bundle{Envelope: []byte{1}, Candidate: []byte("c")}
	m := MirrorProvider{Runtime: stagedRuntime{2: staged}}
	got, err := m.Q3Bundle(context.Background(), 2)
	require.NoError(t, err)
	require.Equal(t, staged, got, "served exactly as staged")
	_, err = m.Q3Bundle(context.Background(), 3)
	require.ErrorIs(t, err, ErrNotMirrored)
	require.ErrorIs(t, err, q3delivery.ErrNotYetCommitted)
	_, err = MirrorProvider{}.Q3Bundle(context.Background(), 2)
	require.ErrorIs(t, err, ErrNotMirrored)
	require.NotErrorIs(t, err, q3delivery.ErrNotYetCommitted)
	_, err = (MirrorProvider{Runtime: failedStagedRead{}}).Q3Bundle(context.Background(), 2)
	require.ErrorIs(t, err, ErrNotMirrored)
	require.NotErrorIs(t, err, q3delivery.ErrNotYetCommitted)
}

// Role separation holds when the lists overlap: a current root, an old root, or any other known root identity listed as a mirror is
// never asked by a non-active node. An active node still asks every root first.
func TestQ3FollowerNonActiveExcludesRootsListedAsMirrors(t *testing.T) {
	all := ids(t, 6)
	current, old, other, mirror := all[0], all[1], all[2], all[3]
	isRoot := map[peer.ID]bool{current: true, old: true, other: true}
	act := &fakeActivator{active: 1}
	var asked []peer.ID
	nonActive := true
	f := &Q3Follower{Runtime: act, AnchorEpoch: 1, CurrentRoots: []peer.ID{current}, OldRoots: func(context.Context, uint64) []peer.ID { return []peer.ID{old} },
		Mirrors:   func() []peer.ID { return []peer.ID{current, old, other, mirror} }, // a misconfigured or dual-role mirror list
		NonActive: func() bool { return nonActive }, IsRoot: func(id peer.ID) bool { return isRoot[id] },
		Fetch: func(_ context.Context, id peer.ID, _ uint64) (q3active.Bundle, error) {
			asked = append(asked, id)
			return q3active.Bundle{}, errors.New("unavailable")
		}}
	require.ErrorIs(t, f.CatchUp(context.Background(), 2), ErrQ3Unavailable)
	require.Equal(t, []peer.ID{mirror}, asked, "only the non-root mirror")

	// without IsRoot the current and old roots are still excluded
	asked, f.IsRoot = nil, nil
	require.ErrorIs(t, f.CatchUp(context.Background(), 2), ErrQ3Unavailable)
	require.Equal(t, []peer.ID{other, mirror}, asked)

	asked, nonActive = nil, false
	require.ErrorIs(t, f.CatchUp(context.Background(), 2), ErrQ3Unavailable)
	require.Equal(t, []peer.ID{current, old, other, mirror}, asked, "an active node: roots first")
}

// Mixed root lists (bootnodes naming roots and shard peers): with authenticated root identities only those are roots. A shard peer named
// among the "roots" is a mirror for a non-active node, and an active node does not ask it as a root.
func TestQ3FollowerRootListsAreFilteredByAuthenticatedIdentity(t *testing.T) {
	all := ids(t, 3)
	root, shard, mirror := all[0], all[1], all[2]
	act := &fakeActivator{active: 1}
	var asked []peer.ID
	nonActive := true
	f := &Q3Follower{Runtime: act, AnchorEpoch: 1, CurrentRoots: []peer.ID{root, shard}, Mirrors: func() []peer.ID { return []peer.ID{shard, mirror} },
		NonActive: func() bool { return nonActive }, IsRoot: func(id peer.ID) bool { return id == root },
		Fetch: func(_ context.Context, id peer.ID, _ uint64) (q3active.Bundle, error) {
			asked = append(asked, id)
			return q3active.Bundle{}, errors.New("unavailable")
		}}
	require.ErrorIs(t, f.CatchUp(context.Background(), 2), ErrQ3Unavailable)
	require.Equal(t, []peer.ID{shard, mirror}, asked, "the listed shard peer is asked; the root is not")
	asked, nonActive = nil, false
	require.ErrorIs(t, f.CatchUp(context.Background(), 2), ErrQ3Unavailable)
	require.Equal(t, []peer.ID{root, shard, mirror}, asked, "active: only the authenticated root as a root, then the mirrors")
}

func TestQ3FollowerWakeInterruptsPeerDiscovery(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	entered, wake := make(chan struct{}, 1), make(chan struct{}, 1)
	var tip atomic.Uint64
	act := &fakeActivator{active: 1}
	f := &Q3Follower{Runtime: act, AnchorEpoch: 1, CurrentRoots: ids(t, 1), Retry: time.Hour, Wake: wake, LocalTip: tip.Load,
		Local: func(_ context.Context, epoch uint64) (q3active.Bundle, error) {
			if tip.Load() >= epoch {
				return q3active.Bundle{}, nil
			}
			return q3active.Bundle{}, ErrQ3Unavailable
		},
		Fetch: func(ctx context.Context, _ peer.ID, _ uint64) (q3active.Bundle, error) {
			select {
			case entered <- struct{}{}:
			default:
			}
			<-ctx.Done()
			return q3active.Bundle{}, ctx.Err()
		}}
	done := make(chan error, 1)
	go func() { done <- f.Run(ctx) }()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("fallback fetch did not start")
	}
	tip.Store(2)
	wake <- struct{}{}
	require.Eventually(t, func() bool { return act.ActiveEpoch() == 2 }, time.Second, time.Millisecond)
	cancel()
	require.NoError(t, <-done)
}

type followerRefusalProbe struct {
	*fakeActivator
	onRefusal func()
}

func (p followerRefusalProbe) Activate(ctx context.Context, b q3active.Bundle) error {
	err := p.fakeActivator.Activate(ctx, b)
	if err != nil {
		p.onRefusal()
	}
	return err
}

func TestQ3FollowerObservesWakeBetweenPeerAttempts(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	wake := make(chan struct{}, 1)
	act := &fakeActivator{active: 1, refuse: map[string]bool{"refused": true}}
	roots := ids(t, 2)
	var firstDiscovery context.Context
	var tip atomic.Uint64
	f := &Q3Follower{
		Runtime: followerRefusalProbe{act, func() {
			// The first remote fetch has returned. Publish while its
			// bundle is being refused, before the next peer is tried.
			require.NoError(t, firstDiscovery.Err())
			tip.Store(2)
			wake <- struct{}{}
			select {
			case <-firstDiscovery.Done():
				require.ErrorIs(t, context.Cause(firstDiscovery), errPairedActivationReady)
			case <-ctx.Done():
				t.Fatal("the discovery reader missed the wake between peers")
			}
		}},
		AnchorEpoch: 1, CurrentRoots: roots, Wake: wake, LocalTip: tip.Load,
		Local: func(_ context.Context, epoch uint64) (q3active.Bundle, error) {
			if tip.Load() >= epoch {
				return q3active.Bundle{Candidate: []byte("local")}, nil
			}
			return q3active.Bundle{}, ErrQ3Unavailable
		},
		Fetch: func(ctx context.Context, id peer.ID, _ uint64) (q3active.Bundle, error) {
			require.Equal(t, roots[0], id, "the local bundle is ready before the next peer")
			firstDiscovery = ctx
			return q3active.Bundle{Candidate: []byte("refused")}, nil
		},
	}
	require.NoError(t, f.CatchUp(ctx, 2))
	require.EqualValues(t, 2, act.ActiveEpoch())
}

func TestQ3FollowerOnlyWakesForTheAwaitedEpoch(t *testing.T) {
	for _, tc := range []struct {
		name  string
		start uint64
	}{
		{name: "restart replays installed epoch", start: 2},
		{name: "paired publication follows peer installation", start: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			const installed, awaited = 2, 3
			act := &fakeActivator{active: tc.start}
			wake := make(chan struct{}, 1)
			observed := make(chan uint64, 2)
			entered := make(chan context.Context, 1)
			var tip atomic.Uint64
			f := &Q3Follower{
				Runtime: act, AnchorEpoch: 1, CurrentRoots: ids(t, 1), Wake: wake, Retry: time.Hour,
				LocalTip: func() uint64 {
					latest := tip.Load()
					observed <- latest
					return latest
				},
				Local: func(_ context.Context, epoch uint64) (q3active.Bundle, error) {
					if tip.Load() >= epoch {
						return q3active.Bundle{Candidate: []byte("local successor")}, nil
					}
					return q3active.Bundle{}, ErrQ3Unavailable
				},
				Fetch: func(ctx context.Context, _ peer.ID, epoch uint64) (q3active.Bundle, error) {
					if epoch == installed {
						return q3active.Bundle{Candidate: []byte("peer predecessor")}, nil
					}
					if epoch == awaited {
						select {
						case entered <- ctx:
						default:
						}
					}
					// No peer can finish discovery for the successor until
					// the paired publication interrupts it.
					<-ctx.Done()
					return q3active.Bundle{}, ctx.Err()
				},
			}
			done := make(chan error, 1)
			go func() { done <- f.Run(ctx) }()
			defer func() {
				cancel()
				require.NoError(t, <-done)
			}()
			var slow context.Context
			select {
			case slow = <-entered:
			case <-ctx.Done():
				t.Fatal("successor discovery did not start")
			}
			require.EqualValues(t, installed, act.ActiveEpoch())
			tip.Store(installed)
			wake <- struct{}{}
			select {
			case latest := <-observed:
				require.EqualValues(t, installed, latest)
			case <-ctx.Done():
				t.Fatal("watcher did not observe the stale publication")
			}
			require.NoError(t, slow.Err(), "the installed epoch must leave the current peer request running")
			tip.Store(awaited)
			wake <- struct{}{}
			select {
			case latest := <-observed:
				require.EqualValues(t, awaited, latest)
			case <-ctx.Done():
				t.Fatal("watcher stopped listening before the successor publication")
			}
			require.Eventually(t, func() bool { return act.ActiveEpoch() == awaited }, time.Second, time.Millisecond)
			require.ErrorIs(t, context.Cause(slow), errPairedActivationReady)
		})
	}
}

func TestQ3FollowerContinuingHintsCannotStarveAValidPeer(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	entered, wake := make(chan struct{}, 1), make(chan struct{}, 1)
	act := &fakeActivator{active: 1}
	var attempts, local atomic.Int32
	var tip atomic.Uint64
	f := &Q3Follower{
		Runtime: act, AnchorEpoch: 1, CurrentRoots: ids(t, 1), Wake: wake, LocalTip: tip.Load, Retry: time.Millisecond,
		Local: func(_ context.Context, epoch uint64) (q3active.Bundle, error) {
			if epoch == 2 {
				local.Add(1)
			}
			return q3active.Bundle{}, ErrQ3Unavailable
		},
		Fetch: func(ctx context.Context, _ peer.ID, epoch uint64) (q3active.Bundle, error) {
			if epoch != 2 {
				return q3active.Bundle{}, ErrQ3Unavailable
			}
			switch attempts.Add(1) {
			case 1:
				entered <- struct{}{}
				<-ctx.Done()
				return q3active.Bundle{}, ctx.Err()
			case 2:
				// Exercise another sweep at the same epoch.
				return q3active.Bundle{}, ErrQ3Unavailable
			}
			select {
			case <-ctx.Done():
				return q3active.Bundle{}, ctx.Err()
			case <-time.After(30 * time.Millisecond):
				return q3active.Bundle{Candidate: []byte("valid peer")}, nil
			}
		},
	}
	done := make(chan error, 1)
	go func() { done <- f.Run(ctx) }()
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("first peer fetch did not start")
	}
	tip.Store(2)
	wake <- struct{}{}
	hintsDone := make(chan struct{})
	go func() {
		defer close(hintsDone)
		tick := time.NewTicker(time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				select {
				case wake <- struct{}{}:
				default:
				}
			}
		}
	}()
	defer func() {
		cancel()
		<-hintsDone
		require.NoError(t, <-done)
	}()
	require.Eventually(t, func() bool { return act.ActiveEpoch() == 2 }, time.Second, time.Millisecond)
	require.EqualValues(t, 3, attempts.Load(), "only the first hint interrupted a peer fetch")
	require.EqualValues(t, 3, local.Load(), "initial discovery, one hint, and the timer retry")
}
