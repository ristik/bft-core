package shardnode

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/core/network"
	"github.com/unicitynetwork/bft-core/internal/testutils/observability"
	testpeer "github.com/unicitynetwork/bft-core/internal/testutils/peer"
)

// twoRoots sends the requests of a client to roots a and b over the production network. Each copy stays under way until the test ends it.
type twoRoots struct {
	*network.ShardNetwork
	started map[peer.ID]chan chan error
	before  func(root peer.ID) // when set, called before a request is handed over for the root
}

func newTwoRoots(t *testing.T) *twoRoots {
	t.Helper()
	n, err := network.NewShardNetwork(testpeer.CreatePeer(t, testpeer.CreatePeerConfiguration(t)), observability.Default(t), network.DefaultShardNetworkOptions)
	require.NoError(t, err)
	r := &twoRoots{ShardNetwork: n, started: map[peer.ID]chan chan error{"a": make(chan chan error, 9), "b": make(chan chan error, 9)}}
	n.SetSendFault(func(_ string, to peer.ID, _ int) (bool, error) {
		end := make(chan error)
		r.started[to] <- end
		return false, <-end
	})
	return r
}

func (r *twoRoots) Send(ctx context.Context, msg any, _ ...peer.ID) error {
	for _, root := range []peer.ID{"a", "b"} {
		if r.before != nil {
			r.before(root)
		}
		if err := r.ShardNetwork.Send(ctx, msg, root); err != nil {
			return err
		}
	}
	return nil
}

func (r *twoRoots) copyTo(t *testing.T, root peer.ID) chan<- error {
	t.Helper()
	select {
	case end := <-r.started[root]:
		return end
	case <-time.After(10 * time.Second):
		t.Fatalf("nothing sent to %s", root)
		return nil
	}
}

func (r *twoRoots) requireNoMore(t *testing.T) {
	t.Helper()
	time.Sleep(50 * time.Millisecond)
	require.Empty(t, r.started["a"])
	require.Empty(t, r.started["b"])
}

func resent(c *BFTClient) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.outstanding.resent
}

func TestResendWhileACopyIsUnderWay(t *testing.T) {
	ctx := t.Context()
	lost := errors.New("lost")
	submit := func(t *testing.T, resends int) (*BFTClient, *twoRoots) {
		f, c, _, _ := timedClient(t, BFTClientOptions{MaxResubmits: resends})
		roots := newTwoRoots(t)
		c.net = roots
		require.NoError(t, c.Submit(ctx, pendingRequest(f)))
		return c, roots
	}
	t.Run("to all roots", func(t *testing.T) {
		c, roots := submit(t, 1)
		a, b := roots.copyTo(t, "a"), roots.copyTo(t, "b")
		for range 3 {
			c.resendStale(ctx, due(c))
		}
		roots.requireNoMore(t)
		require.Zero(t, resent(c), "nothing was sent again")
		a <- lost
		a = roots.copyTo(t, "a") // at once
		b <- nil
		roots.requireNoMore(t)
		require.Equal(t, 1, resent(c))
		c.resendStale(ctx, due(c))
		a <- lost
		roots.requireNoMore(t)
	})
	t.Run("to one of the roots", func(t *testing.T) {
		c, roots := submit(t, 2)
		a, b := roots.copyTo(t, "a"), roots.copyTo(t, "b")
		b <- nil
		require.Eventually(t, func() bool {
			c.resendStale(ctx, due(c))
			return resent(c) == 1
		}, 10*time.Second, 10*time.Millisecond)
		b = roots.copyTo(t, "b")
		roots.requireNoMore(t)
		require.Equal(t, 1, resent(c))
		a <- lost
		a = roots.copyTo(t, "a")
		require.Equal(t, 1, resent(c), "both copies are of the same re-send")
		a <- nil
		b <- nil
		require.Eventually(t, func() bool {
			c.resendStale(ctx, due(c))
			return resent(c) == 2
		}, 10*time.Second, 10*time.Millisecond)
	})
}

// Two re-sends can start at the same time, one of them because the copy it waited for has failed. Together they stay within the limit.
func TestTheLastResendIsCountedOnce(t *testing.T) {
	ctx, lost := t.Context(), errors.New("lost")
	f, c, _, _ := timedClient(t, BFTClientOptions{MaxResubmits: 1})
	roots := newTwoRoots(t)
	c.net = roots
	require.NoError(t, c.Submit(ctx, pendingRequest(f)))
	a, b := roots.copyTo(t, "a"), roots.copyTo(t, "b")
	c.resendStale(ctx, due(c)) // waits for both copies
	a <- nil
	roots.requireNoMore(t)
	require.Zero(t, resent(c))
	roots.before = func(root peer.ID) {
		if root == "b" { // the second re-send has started to a
			a = roots.copyTo(t, "a")
			b <- lost // the first one would go to b now
			roots.requireNoMore(t)
		}
	}
	c.resendStale(ctx, due(c))
	b = roots.copyTo(t, "b")
	roots.requireNoMore(t)
	require.Equal(t, 1, resent(c))
	a <- lost
	b <- lost
	roots.before = nil
	c.resendStale(ctx, due(c))
	roots.requireNoMore(t)
	require.Equal(t, 1, resent(c))
}

// A request whose send is held up is not sent any more once a newer one is on its way, and leaves that one alone.
func TestAHeldUpSendDoesNotReplaceANewerOne(t *testing.T) {
	ctx := t.Context()
	for name, resends := range map[string]int{"without re-sends": -1, "with re-sends": 2} {
		t.Run(name, func(t *testing.T) {
			f, c, _, _ := timedClient(t, BFTClientOptions{MaxResubmits: resends})
			roots := newTwoRoots(t)
			c.net = roots
			newer := pendingRequest(f)
			newer.InputRecord.Hash = bytes.Repeat([]byte{7}, 32)
			roots.before = func(peer.ID) {
				roots.before = nil
				require.NoError(t, c.Submit(ctx, newer))
			}
			require.NoError(t, c.Submit(ctx, pendingRequest(f)))
			a, b := roots.copyTo(t, "a"), roots.copyTo(t, "b")
			roots.requireNoMore(t)
			c.mu.Lock()
			require.Equal(t, newer.InputRecord.Hash, c.outstanding.req.InputRecord.Hash)
			c.mu.Unlock()
			if resends > 0 {
				c.resendStale(ctx, due(c))
				roots.requireNoMore(t) // the newer one's copies are still under way
			}
			a <- nil
			b <- nil
		})
	}
}

// What waits for the copy before it is not sent after the end of the role, of the context or of the network.
func TestAWaitingResendEnds(t *testing.T) {
	for name, end := range map[string]func(role *tokenRole, stop context.CancelFunc, n *twoRoots){
		"with the role":     func(role *tokenRole, _ context.CancelFunc, _ *twoRoots) { role.active.Store(false) },
		"with a new role":   func(role *tokenRole, _ context.CancelFunc, _ *twoRoots) { role.token.Store(2) },
		"with its context":  func(_ *tokenRole, stop context.CancelFunc, _ *twoRoots) { stop() },
		"with the network":  func(_ *tokenRole, _ context.CancelFunc, n *twoRoots) { n.Close() },
		"not without cause": func(*tokenRole, context.CancelFunc, *twoRoots) {},
	} {
		t.Run(name, func(t *testing.T) {
			f, c, _, role, bound := roleClient(t, BFTClientOptions{MaxResubmits: 1})
			roots := newTwoRoots(t)
			c.net = roots
			require.NoError(t, c.Submit(bound(1), pendingRequest(f)))
			a, b := roots.copyTo(t, "a"), roots.copyTo(t, "b")
			ctx, stop := context.WithCancel(t.Context())
			defer stop()
			c.resendStale(ctx, due2(c))
			end(role, stop, roots)
			a <- errors.New("lost")
			if name == "not without cause" {
				a = roots.copyTo(t, "a")
				a <- nil
			}
			roots.requireNoMore(t)
			b <- nil
		})
	}
}

// A request submitted without a role token is judged by whether the node is a follower when a copy starts, one that waited included.
func TestAWaitingResendWithoutATokenEndsWithTheRole(t *testing.T) {
	for name, follower := range map[string]bool{"demoted": true, "still active": false} {
		t.Run(name, func(t *testing.T) {
			f, c, _, role, _ := roleClient(t, BFTClientOptions{MaxResubmits: 1})
			roots := newTwoRoots(t)
			c.net = roots
			require.NoError(t, c.Submit(t.Context(), pendingRequest(f)))
			a, b := roots.copyTo(t, "a"), roots.copyTo(t, "b")
			c.resendStale(t.Context(), due2(c))
			role.active.Store(!follower)
			a <- errors.New("lost")
			if !follower {
				a = roots.copyTo(t, "a")
				a <- nil
			}
			roots.requireNoMore(t)
			b <- nil
		})
	}
}

// After Close no re-send starts, also to a root to which nothing is under way.
func TestNoResendAfterClose(t *testing.T) {
	f, c, _, _ := timedClient(t, BFTClientOptions{MaxResubmits: 2})
	roots := newTwoRoots(t)
	c.net = roots
	require.NoError(t, c.Submit(t.Context(), pendingRequest(f)))
	a, b := roots.copyTo(t, "a"), roots.copyTo(t, "b")
	a <- nil
	time.Sleep(50 * time.Millisecond) // nothing is under way to a any more
	roots.Close()
	c.resendStale(t.Context(), due(c))
	b <- errors.New("lost")
	roots.requireNoMore(t)
	require.Zero(t, resent(c))
}
