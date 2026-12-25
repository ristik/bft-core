package network

import (
	"context"
	"fmt"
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

// A host this node never asked has one message waiting at most; a root it asked keeps its places beside it. A place is free again once the
// message is taken over.
func TestCertificatePlacesOfAskedRoots(t *testing.T) {
	shard := senderTestShard(t)
	root, fromRoot := certificateHost(t, shard)
	_, fromOther := certificateHost(t, shard)
	ask(t, shard, root)

	require.True(t, fromOther(), "a host nobody asked is still heard: it may be a root this node does not know yet")
	require.False(t, fromOther())
	for range 5 {
		require.True(t, fromRoot())
	}
	shard.Delivered(<-shard.ReceivedChannel())
	require.True(t, fromOther())
}

// When every root is new, the first request to one gives it its places; before that it is heard like any unknown host.
func TestCertificatePlacesAfterASwitchOfAllRoots(t *testing.T) {
	shard := senderTestShard(t)
	before, _ := certificateHost(t, shard)
	after, fromNew := certificateHost(t, shard)
	ask(t, shard, before)
	require.True(t, fromNew(), "the certificate from which this node learns the new roots")
	require.False(t, fromNew())
	ask(t, shard, after)
	for range 3 {
		require.True(t, fromNew())
	}
}

func TestSenderBudget(t *testing.T) {
	now := time.Now()
	var asked askedPeers
	asked.add([]peer.ID{"root 1", "root 2"}, now)
	b := newSenderBudget(func(id peer.ID) bool { return asked.known(id, now) }, certificateBytesPerRoot, certificateBytesOthers, certificateMinCharge)
	places := func(id func(i int) peer.ID, size int64) (n int) {
		for n < 1000 {
			if _, ok := b.reserve(id(n), size); !ok {
				break
			}
			n++
		}
		return n
	}
	one := func(id peer.ID) func(int) peer.ID { return func(int) peer.ID { return id } }

	require.Equal(t, 256, places(one("root 1"), 100), "small messages count too")
	require.Equal(t, 1, places(one("other"), 100))
	require.Equal(t, 31, places(func(i int) peer.ID { return peer.ID(fmt.Sprint("other ", i)) }, 100), "all other hosts together")
	require.Equal(t, 256, places(one("root 2"), 100), "whatever the others hold")
	require.EqualValues(t, 2*certificateBytesPerRoot+certificateBytesOthers, b.Used())

	b = newSenderBudget(func(id peer.ID) bool { return asked.known(id, now) }, certificateBytesPerRoot, certificateBytesOthers, certificateMinCharge)
	largest := int64(certification.MaxCertificationResponseV4Frame)
	require.Equal(t, 1, places(func(i int) peer.ID { return peer.ID(fmt.Sprint("other ", i)) }, largest), "the largest message fits an unknown host's place")
	require.LessOrEqual(t, int64(places(one("root 1"), largest))*largest, int64(certificateBytesPerRoot))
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
