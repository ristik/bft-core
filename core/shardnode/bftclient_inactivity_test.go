package shardnode

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/network"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/network/protocol/handshake"
	testpeer "github.com/unicitynetwork/bft-core/internal/testutils/peer"
	"github.com/unicitynetwork/bft-go-base/types"
)

// lapsedFeedNet is a root whose certificate feed to this node has lapsed: it answers every handshake with its last certification
// response, as rootchain/node.go onHandshake does, and sends nothing else. That is what a node sees once its subscription quota at
// every root is spent and nothing refills it, for example because its certification requests do not reach the roots (bft-core#558:
// requests held at every root while repeat certificates kept spending the quota).
type lapsedFeedNet struct {
	mu         sync.Mutex
	handshakes []time.Time
	stamp      func() int64 // optional: the client's own time of the handshake being sent
	stamps     []int64
	received   chan any
	response   *certification.CertificationResponse
}

func (n *lapsedFeedNet) Send(ctx context.Context, msg any, _ ...peer.ID) error {
	if done := network.WatchSend(ctx); done != nil {
		done(false)
	}
	switch msg.(type) {
	case *handshake.Handshake, handshake.Handshake:
	default:
		return nil // a certification request: lost, it refills nothing
	}
	n.mu.Lock()
	n.handshakes = append(n.handshakes, time.Now())
	if n.stamp != nil {
		n.stamps = append(n.stamps, n.stamp())
	}
	n.mu.Unlock()
	select {
	case n.received <- n.response:
	default:
	}
	return nil
}

func (n *lapsedFeedNet) ReceivedChannel() <-chan any { return n.received }

func (*lapsedFeedNet) Delivered(any) {}

func (n *lapsedFeedNet) sent() []time.Time {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]time.Time(nil), n.handshakes...)
}

func (n *lapsedFeedNet) stamped() []int64 {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]int64(nil), n.stamps...)
}

// handshakeCountDriver reports how many handshakes had been sent when the first certificate reached the driver. It runs on the
// client's Run goroutine, which sends the renewal for that certificate next, so that count is the renewal's index.
type handshakeCountDriver struct {
	net  *lapsedFeedNet
	once sync.Once
	got  chan int
}

func (d *handshakeCountDriver) HandleCertificate(context.Context, *types.UnicityCertificate, *certification.TechnicalRecord) error {
	d.once.Do(func() { d.got <- len(d.net.sent()) })
	return nil
}

// A node whose feed has lapsed is not cut off for good: after InactivityTimeout without a certification response it subscribes
// again, and the root's answer to a handshake is its latest certificate. The miss is bounded by InactivityTimeout (plus one
// heartbeat), and the node does not ask sooner than that.
func TestALapsedCertificateFeedIsRenewedAfterTheInactivityTimeout(t *testing.T) {
	const inactivity, heartbeat = 400 * time.Millisecond, 20 * time.Millisecond
	f := newConfBindingFixture(t)
	net := &lapsedFeedNet{received: make(chan any, 4), response: f.respond(f.ucMine)}
	driver := &handshakeCountDriver{net: net, got: make(chan int, 1)}
	client, err := NewBFTClient(testpeer.CreatePeer(t, testpeer.CreatePeerConfiguration(t)), net, f.signer, authPartitionID, types.ShardID{}, f.confMine,
		stubTrustBaseStore{tb: f.tb}, driver, nil,
		BFTClientOptions{HandshakeNodes: 1, CertNodes: 1, HeartbeatInterval: heartbeat, InactivityTimeout: inactivity})
	require.NoError(t, err)
	net.stamp = client.lastHandshake.Load
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- client.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-done })

	// far above the timeout under test and below the 30s default: it stops a hung test and a node that ignores its option
	const hung = 10 * time.Second
	var renewal int
	select {
	case renewal = <-driver.got:
	case <-time.After(hung):
		t.Fatal("the initial handshake was not answered")
	}
	// The node handshakes for the certificate that answer carried (it submitted nothing for it, so it renews by itself:
	// renewSubscriptionIfIdle). Nothing new arrives after that, and it asks again by itself, twice here.
	require.Eventually(t, func() bool { return len(net.stamped()) >= renewal+3 }, hung, heartbeat/2, "the node never subscribed again")

	// The gaps are between the client's own handshake times, which it takes on deciding to send, so a slow test or send cannot
	// shorten them. Each is at least the timeout: nothing is sent while the feed is merely quiet, and a lapsed feed is asked about
	// once per timeout, not once per heartbeat (an answer that only repeats the held certificate does not restart the progress clock).
	stamps := net.stamped()
	for i := renewal + 1; i <= renewal+2; i++ {
		gap := time.Duration(stamps[i] - stamps[i-1])
		require.GreaterOrEqual(t, gap, inactivity, "handshake %d came %s after the previous one", i, gap)
	}
}

func TestSubscriptionWatchdogRunsBeforeTheHeartbeat(t *testing.T) {
	const t2 = 400 * time.Millisecond
	f := newConfBindingFixture(t)
	net := &lapsedFeedNet{received: make(chan any, 4), response: f.respond(f.ucMine)}
	client, err := NewBFTClient(testpeer.CreatePeer(t, testpeer.CreatePeerConfiguration(t)), net, f.signer, authPartitionID, types.ShardID{}, f.confMine,
		stubTrustBaseStore{tb: f.tb}, &firstUCDriver{got: make(chan struct{})}, nil,
		BFTClientOptions{HandshakeNodes: 1, CertNodes: 1, HeartbeatInterval: 5 * time.Second, InactivityTimeout: time.Hour,
			T2Timeout: t2, MaxResubmits: -1})
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- client.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-done })
	require.Eventually(t, func() bool { return len(net.sent()) == 2 }, 2*time.Second, 5*time.Millisecond)

	before := time.Now()
	require.NoError(t, client.Submit(ctx, pendingRequest(f)))
	require.Eventually(t, func() bool { return len(net.sent()) >= 4 }, 3*time.Second, 5*time.Millisecond)
	sent := net.sent()
	require.GreaterOrEqual(t, sent[2].Sub(before), t2, "the first watchdog handshake waits at least one T2")
	require.GreaterOrEqual(t, sent[3].Sub(sent[2]), t2, "a duplicate reply leaves the stall armed, but retries are paced")
}

func TestSubscriptionWatchdogMeasuresFromTheFirstSuccessfulSend(t *testing.T) {
	const t2 = 2 * time.Second
	ctx := context.Background()
	w := newPendingWorld(t, BFTClientOptions{HandshakeNodes: 1, T2Timeout: t2, ResendInterval: 50 * time.Millisecond})
	net := &lapsedFeedNet{}
	w.c.net = net
	require.NoError(t, w.c.Submit(ctx, pendingRequest(w.f)))
	first := w.c.outstanding.submittedAt
	require.False(t, first.IsZero())
	w.c.resendStale(ctx, first.Add(t2-time.Millisecond))
	require.EqualValues(t, 1, w.c.outstanding.resent)
	w.accept(t, w.f.ucMine)
	w.accept(t, w.uc(t, 3, 40))

	w.c.recordedT2.Store(int64(2 * t2))
	w.c.watchSubscription(ctx, first.Add(2*t2-time.Millisecond))
	require.Empty(t, net.sent(), "the T2 of the chain's timing record replaces the configured one")
	w.c.recordedT2.Store(0)
	w.c.watchSubscription(ctx, first.Add(t2-time.Millisecond))
	require.Empty(t, net.sent())
	w.c.watchSubscription(ctx, first.Add(t2))
	require.Len(t, net.sent(), 1, "a resend, duplicate and stale certificate leave the original deadline in place")
	w.c.watchSubscription(ctx, first.Add(t2))
	require.Len(t, net.sent(), 1, "rechecking the same due time does not send again")

	w.accept(t, w.uc(t, 4, 60))
	w.c.watchSubscription(ctx, time.Now().Add(t2))
	require.Len(t, net.sent(), 1, "an authenticated repeat in a later root round retires the pending generation")
}

func TestSubscriptionWatchdogPacesAnOverdueTickFromLookupStart(t *testing.T) {
	const t2 = 2 * time.Second
	ctx := context.Background()
	w := newPendingWorld(t, BFTClientOptions{HandshakeNodes: 1, T2Timeout: t2})
	net := &lapsedFeedNet{}
	w.c.net = net
	require.NoError(t, w.c.Submit(ctx, pendingRequest(w.f)))

	// The Run loop was busy for more than one T2 after this tick was queued.
	tick := time.Now().Add(-2 * t2)
	w.c.outstanding.submittedAt = tick.Add(-t2)
	w.c.lastHandshake.Store(w.c.outstanding.submittedAt.UnixNano())
	store := &flakyTrustStore{tb: w.f.tb, missing: 1, err: errIncomplete}
	w.c.trustBaseStore = store
	beforeLookup := time.Now()
	w.c.watchSubscription(ctx, tick)
	require.EqualValues(t, 1, store.calls.Load())
	require.Empty(t, net.sent(), "the first lookup failed")

	w.c.watchSubscription(ctx, beforeLookup.Add(t2-time.Nanosecond))
	require.EqualValues(t, 1, store.calls.Load(), "no new lookup within one T2 of the actual start")
	w.c.watchSubscription(ctx, time.Now().Add(t2))
	require.EqualValues(t, 2, store.calls.Load())
	require.Len(t, net.sent(), 1, "the next due lookup can renew the subscription")
}

func TestSubscriptionWatchdogArmsOnSuccessfulResendAfterFailure(t *testing.T) {
	const t2 = 2 * time.Second
	ctx := context.Background()
	w := newPendingWorld(t, BFTClientOptions{HandshakeNodes: 1, T2Timeout: t2, ResendInterval: 50 * time.Millisecond})
	net := &flakyNet{fail: 1}
	w.c.net = net
	store := &flakyTrustStore{tb: w.f.tb}
	w.c.trustBaseStore = store
	lastHandshake := w.c.lastHandshake.Load()

	require.ErrorContains(t, w.c.Submit(ctx, pendingRequest(w.f)), "stream reset")
	require.Zero(t, w.c.outstanding.submittedAt)
	w.c.watchSubscription(ctx, time.Now().Add(2*t2))
	require.EqualValues(t, 1, store.calls.Load(), "only the failed submission looked up a trust base")

	beforeResend := time.Now()
	w.c.resendStale(ctx, due(w.c))
	require.Len(t, net.sent(), 1, "the resend delivered the pending request")
	armed := w.c.outstanding.submittedAt
	require.False(t, armed.Before(beforeResend))

	w.c.watchSubscription(ctx, armed.Add(t2-time.Nanosecond))
	require.EqualValues(t, 2, store.calls.Load(), "the watchdog waits one T2 after the successful resend")
	w.c.watchSubscription(ctx, armed.Add(t2))
	require.EqualValues(t, 3, store.calls.Load())
	require.Greater(t, w.c.lastHandshake.Load(), lastHandshake)
}

func TestSubscriptionWatchdogChecksRoleAndRequestGenerationAtSend(t *testing.T) {
	const t2 = 2 * time.Second
	ctx := context.Background()
	for name, change := range map[string]func(*BFTClient, *tokenRole){
		"role token": func(_ *BFTClient, role *tokenRole) { role.token.Add(1) },
		"request generation": func(c *BFTClient, _ *tokenRole) {
			c.mu.Lock()
			defer c.mu.Unlock()
			c.noteAdoptedLocked(UCRepeat)
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := newPendingWorld(t, BFTClientOptions{HandshakeNodes: 1, T2Timeout: t2})
			net := &lapsedFeedNet{}
			w.c.net = net
			role := &tokenRole{}
			role.active.Store(true)
			role.token.Store(1)
			w.c.SetRole(role)
			// An unbound request isolates the watchdog's own role-token check.
			require.NoError(t, w.c.Submit(ctx, pendingRequest(w.f)))

			var installed atomic.Uint64
			installed.Store(w.f.ucMine.GetRootEpoch())
			var lookedUp bool
			w.c.trustBaseStore = supersedingStore{
				epochTrustStore: epochTrustStore{TrustBaseStore: w.c.trustBaseStore, installed: &installed},
				hook: func() {
					lookedUp = true
					change(w.c, role)
				},
			}
			w.c.watchSubscription(ctx, w.c.outstanding.submittedAt.Add(t2))
			require.True(t, lookedUp)
			require.Empty(t, net.sent(), "the change during lookup prevents the handshake")
		})
	}
}

func TestSubscriptionWatchdogChecksActivationAtSend(t *testing.T) {
	const t2 = 2 * time.Second
	ctx := context.Background()
	w := newPendingWorld(t, BFTClientOptions{HandshakeNodes: 1, T2Timeout: t2})
	net := &lapsedFeedNet{}
	w.c.net = net
	built := w.f.ucMine.GetRootEpoch()
	var installed atomic.Uint64
	var arm atomic.Bool
	installed.Store(built)
	w.c.trustBaseStore = racingTrustStore{
		epochTrustStore: epochTrustStore{TrustBaseStore: w.c.trustBaseStore, installed: &installed}, built: built, arm: &arm,
	}
	require.NoError(t, w.c.Submit(ctx, pendingRequest(w.f)))
	arm.Store(true)
	w.c.watchSubscription(ctx, w.c.outstanding.submittedAt.Add(t2))
	require.Equal(t, built+1, installed.Load())
	require.Empty(t, net.sent(), "an activation during trust-base lookup prevents a handshake to the old roots")
}
