package shardnode

import (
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
	return r.ShardNetwork.Send(ctx, msg, "a", "b")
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
	resent := func(c *BFTClient) int { return int(c.outstanding.resent.Load()) }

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
