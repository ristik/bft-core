package shardnode

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-go-base/types"

	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
)

// placesNet counts how often each received message was reported as delivered.
type placesNet struct {
	admissionTestNet
	mu        sync.Mutex
	delivered map[any]int
}

func (n *placesNet) Delivered(msg any) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.delivered[msg]++
}

func (n *placesNet) count() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return len(n.delivered)
}

// blockingDriver holds the first delivery until it is released.
type blockingDriver struct {
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func (d *blockingDriver) HandleCertificate(context.Context, *types.UnicityCertificate, *certification.TechnicalRecord) error {
	d.once.Do(func() { close(d.entered); <-d.release })
	return nil
}

// Every message the client takes from the network gives its sender's place back exactly once: those handled, those skipped as outdated or
// invalid, those read during a delivery, and those left over when the client stops. A message read during a delivery uses its place until then.
func TestClientReleasesEveryPlace(t *testing.T) {
	f := newConfBindingFixture(t)
	net := &placesNet{admissionTestNet: admissionTestNet{received: make(chan any, 1000)}, delivered: map[any]int{}}
	client, _ := f.client(f.confMine)
	driver := &blockingDriver{entered: make(chan struct{}), release: make(chan struct{})}
	client.net, client.signer, client.driver = net, f.signer, driver
	client.opts = BFTClientOptions{HandshakeNodes: 1, CertNodes: 1, HeartbeatInterval: time.Hour, InactivityTimeout: time.Hour}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- client.Run(ctx) }()

	valid := func() any { r := *f.respond(f.ucMine); return &r }
	net.received <- valid()
	<-driver.entered
	for i := range 300 {
		if i%2 == 0 {
			net.received <- valid()
		} else {
			net.received <- &certification.CertificationResponse{}
		}
	}
	require.Eventually(t, func() bool { return len(net.received) == 0 }, 5*time.Second, time.Millisecond, "read while the delivery is in progress")
	require.Equal(t, 1, net.count(), "but not taken over yet")
	close(driver.release)
	require.Eventually(t, func() bool { return net.count() == 301 }, 20*time.Second, time.Millisecond)
	time.Sleep(50 * time.Millisecond) // the client waits for the next message now, and takes it another way
	net.received <- valid()
	require.Eventually(t, func() bool { return net.count() == 302 }, 5*time.Second, time.Millisecond)
	cancel()
	<-done
	for _, n := range net.delivered {
		require.Equal(t, 1, n)
	}
}

// A client that ends with messages read ahead gives their places back as well.
func TestClientReleasesWhatItLeaves(t *testing.T) {
	f := newConfBindingFixture(t)
	net := &placesNet{admissionTestNet: admissionTestNet{received: make(chan any, 100)}, delivered: map[any]int{}}
	client, _ := f.client(f.confMine)
	driver := &blockingDriver{entered: make(chan struct{}), release: make(chan struct{})}
	client.net, client.signer, client.driver = net, f.signer, driver
	client.opts = BFTClientOptions{HandshakeNodes: 1, CertNodes: 1, HeartbeatInterval: time.Hour, InactivityTimeout: time.Hour}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- client.Run(ctx) }()

	net.received <- f.respond(f.ucMine)
	<-driver.entered
	for range 20 {
		r := *f.respond(f.ucMine)
		net.received <- &r
	}
	require.Eventually(t, func() bool { return len(net.received) == 0 }, 5*time.Second, time.Millisecond)
	cancel()
	close(driver.release)
	<-done
	require.Equal(t, 21, net.count())
	for _, n := range net.delivered {
		require.Equal(t, 1, n)
	}
}
