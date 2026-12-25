package network

import (
	"context"
	"math/rand"
	"testing"
	"time"

	libp2pnetwork "github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/peerstore"
	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/network/protocol/handshake"
	"github.com/unicitynetwork/bft-core/internal/testutils/observability"
	"github.com/unicitynetwork/bft-go-base/types"
)

func senderTestShard(t *testing.T) *ShardNetwork {
	n, err := NewShardNetwork(createPeer(t), observability.Default(t), DefaultShardNetworkOptions)
	require.NoError(t, err)
	t.Cleanup(n.Close)
	return n
}

// certificateHost is a host connected to the shard node; send gives it one certificate, and reports whether the shard node queued it.
func certificateHost(t *testing.T, shard *ShardNetwork) (id peer.ID, send func() bool) {
	p := createPeer(t)
	nw, err := NewLibP2PNetwork(p, 10, observability.Default(t))
	require.NoError(t, err)
	require.NoError(t, nw.RegisterSendProtocols([]SendProtocolDescription{
		{ProtocolID: ProtocolUnicityCertificates, Timeout: 10 * time.Second, MsgType: certification.CertificationResponse{}}}))
	p.Network().Peerstore().AddAddrs(shard.self.ID(), shard.self.MultiAddresses(), peerstore.PermanentAddrTTL)
	shard.self.Network().Peerstore().AddAddrs(p.ID(), p.MultiAddresses(), peerstore.PermanentAddrTTL)
	require.Eventually(t, func() bool { // connected first: hosts that dial each other at the same time may refuse both dials
		_, err := p.Network().DialPeer(context.Background(), shard.self.ID())
		return err == nil
	}, 20*time.Second, 50*time.Millisecond)
	return p.ID(), func() bool {
		before := len(shard.receivedMsgs)
		require.NoError(t, nw.Send(context.Background(), testCertResponse(t, nil), shard.self.ID()))
		deadline := time.Now().Add(400 * time.Millisecond)
		for time.Now().Before(deadline) {
			if len(shard.receivedMsgs) > before {
				return true
			}
			time.Sleep(time.Millisecond)
		}
		return false
	}
}

func ask(t *testing.T, shard *ShardNetwork, roots ...peer.ID) {
	require.NoError(t, shard.Send(context.Background(), &handshake.Handshake{PartitionID: 1, ShardID: types.ShardID{}, NodeID: shard.self.ID().String()}, roots...))
}

// A host this node never asked cannot take the places of a root it asked, nor all the common ones: another one is still heard. A place is
// free again once the message is taken over.
func TestCertificatePlacesOfAskedRoots(t *testing.T) {
	shard := senderTestShard(t)
	root, fromRoot := certificateHost(t, shard)
	_, fromOther := certificateHost(t, shard)
	_, fromNext := certificateHost(t, shard)
	ask(t, shard, root)

	taken := 0
	for fromOther() {
		taken++
	}
	require.Equal(t, certificateBytesShared/2/certificateMinCharge, taken)
	require.True(t, fromNext())
	for range 5 {
		require.True(t, fromRoot())
	}
	for range 8 {
		shard.Delivered(<-shard.ReceivedChannel())
	}
	require.True(t, fromOther())
}

// When every root is new, the certificate of one this node has not asked is heard, and the first request to it gives it its own places.
func TestCertificatePlacesAfterASwitchOfAllRoots(t *testing.T) {
	shard := senderTestShard(t)
	before, _ := certificateHost(t, shard)
	after, fromNew := certificateHost(t, shard)
	ask(t, shard, before)
	require.True(t, fromNew(), "the certificate from which this node learns the new roots")
	for fromNew() {
	}
	ask(t, shard, after)
	for range 3 {
		require.True(t, fromNew())
	}
}

func TestSenderBudget(t *testing.T) {
	known := map[peer.ID]bool{"root 1": true, "root 2": true}
	budget := func() *IngressBudget {
		return newSenderBudget(func(id peer.ID) bool { return known[id] }, certificateBytesPerRoot, certificateBytesShared, certificateMinCharge)
	}
	receive := func(b *IngressBudget, id peer.ID, size int64) (ingressCharge, bool) {
		c := ingressCharge{peer: id}
		for left := size; left > 0; left -= chargeStep {
			if b.grow(&c, min(left, chargeStep)) != nil {
				b.release(c)
				return c, false
			}
		}
		return c, true
	}
	places := func(b *IngressBudget, id peer.ID, size int64) (n int) {
		for n < 1000 {
			if _, ok := receive(b, id, size); !ok {
				break
			}
			n++
		}
		return n
	}

	b := budget()
	const own, shared = certificateBytesPerRoot / certificateMinCharge, certificateBytesShared / certificateMinCharge
	require.Equal(t, shared/2, places(b, "a", 100), "small messages count too")
	require.Equal(t, shared/4, places(b, "b", 100))
	require.Equal(t, shared/8, places(b, "c", 100))
	require.GreaterOrEqual(t, places(b, "root 1", 100), own, "whatever the others hold")
	require.GreaterOrEqual(t, places(b, "root 2", 100), own)
	require.NotZero(t, places(b, "d", 100), "something is left for the next one")

	b = budget()
	largest := int64(certification.MaxCertificationResponseV4Frame)
	require.NotZero(t, places(b, "a", largest), "the largest message of an unknown host")
	require.NotZero(t, places(b, "b", largest))

	// a root whose request is long ago, and that still has messages waiting: everything is given back in the end
	b = budget()
	var held []ingressCharge
	for range own + 10 {
		c, ok := receive(b, "root 1", 100)
		require.True(t, ok)
		held = append(held, c)
	}
	known["root 1"] = false
	_, ok := receive(b, "root 1", 100)
	require.False(t, ok)
	for _, c := range held {
		b.release(c)
	}
	require.Zero(t, b.Used())
	require.Zero(t, b.usedGeneral)
	require.Empty(t, b.shares)
	require.Equal(t, shared/2, places(b, "root 1", 100))
}

// The books of the shared bytes stay right while hosts change between asked and not asked with messages waiting.
func TestSenderBudgetWhileRootsChange(t *testing.T) {
	seed := time.Now().UnixNano()
	t.Logf("seed %d", seed)
	rnd := rand.New(rand.NewSource(seed)) // #nosec G404 test
	hosts := []peer.ID{"a", "b", "c", "d"}
	known := map[peer.ID]bool{}
	b := newSenderBudget(func(id peer.ID) bool { return known[id] }, 1000, 800, 10)
	held := map[peer.ID][]ingressCharge{}
	for range 20_000 {
		id := hosts[rnd.Intn(len(hosts))]
		switch rnd.Intn(5) {
		case 0:
			known[id] = !known[id]
		case 1, 2:
			c := ingressCharge{peer: id}
			if b.grow(&c, 1+rnd.Int63n(300)) == nil {
				held[id] = append(held[id], c)
			}
		default:
			if n := len(held[id]); n > 0 {
				i := rnd.Intn(n)
				b.release(held[id][i])
				held[id] = append(held[id][:i], held[id][i+1:]...)
			}
		}
		var shared int64
		for _, s := range b.shares {
			shared += s.over
		}
		require.Equal(t, shared, b.usedGeneral)
		require.LessOrEqual(t, b.usedGeneral, b.general)
	}
	for _, charges := range held {
		for _, c := range charges {
			b.release(c)
		}
	}
	require.Zero(t, b.Used())
	require.Zero(t, b.usedGeneral)
	require.Empty(t, b.shares)
}

// A root counts as asked for a while after the last message to it, and the list keeps no others.
func TestAskedPeersExpire(t *testing.T) {
	now := time.Now()
	var asked askedPeers
	require.False(t, asked.known("a", now))
	asked.add([]peer.ID{"a", "b"}, now)
	asked.add([]peer.ID{"b"}, now.Add(askedFor/2))
	require.True(t, asked.known("a", now.Add(askedFor)))
	later := now.Add(askedFor + time.Second)
	require.False(t, asked.known("a", later))
	require.True(t, asked.known("b", later))
	asked.add([]peer.ID{"c"}, later)
	require.Len(t, asked.until, 2)
}

// The consumer still sees the backlog of the queue, which it uses to skip outdated certificates.
func TestShardNetworkKeepsTheBacklogVisible(t *testing.T) {
	shard := senderTestShard(t)
	root, send := certificateHost(t, shard)
	ask(t, shard, root)
	received := shard.ReceivedChannel()
	for range 3 {
		require.True(t, send())
	}
	require.Len(t, received, 3)
	require.Equal(t, int(DefaultShardNetworkOptions.ReceivedChannelCapacity), cap(received))
}

// A shard node that is its own root gets its messages back as they were sent, as values too, without a place in the queue.
func TestShardNetworkDeliversItsOwnMessages(t *testing.T) {
	shard := senderTestShard(t)
	require.NoError(t, shard.Send(t.Context(), handshake.Handshake{ShardID: types.ShardID{}, NodeID: "node"}, shard.self.ID()))
	select {
	case msg := <-shard.ReceivedChannel():
		require.IsType(t, handshake.Handshake{}, msg)
		require.NotPanics(t, func() { shard.Delivered(msg) })
		shard.TrackOrigins()
		require.NotPanics(t, func() { _, _, ok := shard.TakeOrigin(msg); require.False(t, ok) })
	case <-time.After(5 * time.Second):
		t.Fatal("nothing received")
	}
}

// One host holds a few of the quality pair server's places; another one is still served.
func TestQualityPairPlacesPerHost(t *testing.T) {
	server, busy, other := createPeer(t), createPeer(t), createPeer(t)
	raw := qualityFrameFixture(t)
	key := QualityPairKey{Network: 3, Partition: 8, TRHash: [32]byte{1}}
	server.RegisterProtocolHandler(ProtocolQualityPair, NewQualityPairServer(func(QualityPairKey) bool { return true },
		func(QualityPairKey) ([]byte, error) { return raw, nil }).Handler)
	for _, p := range []*Peer{busy, other} {
		p.Network().Peerstore().AddAddrs(server.ID(), server.MultiAddresses(), peerstore.PermanentAddrTTL)
	}
	for range 2 * qualityPairPerPeer { // answered requests give their places back
		_, err := NewQualityPairFetcher(other).Fetch(t.Context(), key, []peer.ID{server.ID()}, func([]byte) error { return nil })
		require.NoError(t, err)
	}
	var open []libp2pnetwork.Stream
	for range qualityPairConcurrency { // requests that are begun and not finished
		s, err := busy.CreateStream(t.Context(), server.ID(), ProtocolQualityPair)
		require.NoError(t, err)
		_, _ = s.Write([]byte{1})
		open = append(open, s)
	}
	time.Sleep(100 * time.Millisecond)
	ctx, cancel := context.WithTimeout(t.Context(), time.Second) // below qualityPairDeadline, which ends the open requests
	defer cancel()
	got, err := NewQualityPairFetcher(other).Fetch(ctx, key, []peer.ID{server.ID()}, func([]byte) error { return nil })
	require.NoError(t, err)
	require.Equal(t, raw, got)
	for _, s := range open {
		_ = s.Reset()
	}
}
