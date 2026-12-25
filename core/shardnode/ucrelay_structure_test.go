package shardnode

import (
	"context"
	"crypto"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/peerstore"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-go-base/types"

	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/quorumweight"
	"github.com/unicitynetwork/bft-core/internal/testutils/messagecases"
	testpeer "github.com/unicitynetwork/bft-core/internal/testutils/peer"
)

// A peer's answer to a relay request with a certificate that names an oversized shard is refused when it is read, and the client goes on:
// the root's certificate that follows is delivered at once.
func TestRelayedCertificateWithAnOversizedShardIsRefused(t *testing.T) {
	f := newConfBindingFixture(t)
	good := f.respond(f.ucMine)
	raw, err := types.Cbor.Marshal(&good.UC)
	require.NoError(t, err)
	var long types.UnicityCertificate
	require.NoError(t, types.Cbor.Unmarshal(raw, &long))
	long.ShardTreeCertificate.Shard = messagecases.ShardOfBits(8 * (256 << 10))

	node := testpeer.CreatePeer(t, testpeer.CreatePeerConfiguration(t))
	relay := testpeer.CreatePeer(t, testpeer.CreatePeerConfiguration(t))
	relay.RegisterProtocolHandler(UCRelayProtocol, NewUCRelayServer(func() (*types.UnicityCertificate, *certification.TechnicalRecord) { return &long, &good.Technical },
		func(peer.ID) bool { return true }).Handler)
	node.Network().Peerstore().AddAddrs(relay.ID(), relay.MultiAddresses(), peerstore.PermanentAddrTTL)

	_, _, err = FetchHeldPair(context.Background(), node, relay.ID())
	require.ErrorIs(t, err, ErrUCRelay)
	require.ErrorIs(t, quorumweight.VerifyUC(&long, f.tb, crypto.SHA256, authPartitionID, types.ShardID{}, f.confMine), certification.ErrStructure,
		"and the verification refuses it by its size, whoever hands it over")

	net := &lateRootNet{received: make(chan any, 4)}
	driver := &firstUCDriver{got: make(chan struct{})}
	client, err := NewBFTClient(node, net, f.signer, authPartitionID, types.ShardID{}, f.confMine, stubTrustBaseStore{tb: f.tb}, driver, nil,
		BFTClientOptions{HandshakeNodes: 1, CertNodes: 1, HeartbeatInterval: time.Hour, InactivityTimeout: time.Hour})
	require.NoError(t, err)
	client.SetRelay(node, func() []peer.ID { return []peer.ID{relay.ID()} }, 50*time.Millisecond)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- client.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	time.Sleep(time.Second) // several relay answers have come and gone
	net.received <- f.respond(f.ucMine)
	select {
	case <-driver.got:
	case <-time.After(20 * time.Second):
		t.Fatal("the root's certificate was not delivered: the client is busy with the relayed one")
	}
}
