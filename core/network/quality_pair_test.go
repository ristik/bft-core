package network

import (
	"bytes"
	"context"
	"crypto/sha256"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/peerstore"
	"github.com/libp2p/go-libp2p/p2p/net/swarm"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/continuity/quality"
	"github.com/unicitynetwork/bft-go-base/types"
)

func qualityFrameFixture(t *testing.T) []byte {
	t.Helper()
	s := quality.Summary{Profile: quality.TestProfile, RootEpoch: 1, Rows: make([]quality.Row, 4)}
	for i := range s.Rows {
		s.Rows[i] = quality.Row{Lower: quality.Fraction{Den: 1}, Upper: quality.Fraction{Num: 1, Den: 1}}
	}
	raw, err := quality.EncodePair(quality.Record{Summary: s}, quality.Record{Summary: s})
	require.NoError(t, err)
	return raw
}

func TestQualityPairExchangeChecksScopeAndWitness(t *testing.T) {
	server, client := createPeer(t), createPeer(t)
	client.Network().Peerstore().AddAddrs(server.ID(), server.MultiAddresses(), peerstore.PermanentAddrTTL)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	require.NoError(t, client.host.Connect(ctx, peer.AddrInfo{ID: server.ID(), Addrs: server.MultiAddresses()}))
	raw := qualityFrameFixture(t)
	key := QualityPairKey{Network: 3, Partition: 8, Shard: types.ShardID{}, TRHash: sha256.Sum256([]byte("authorized TR"))}
	server.RegisterProtocolHandler(ProtocolQualityPair, NewQualityPairServer(func(k QualityPairKey) bool {
		return k.Network == key.Network && k.Partition == key.Partition && k.Shard.Equal(key.Shard)
	}, func(k QualityPairKey) ([]byte, error) {
		if !key.Equal(k) {
			return nil, quality.ErrMissing
		}
		return raw, nil
	}).Handler)
	fetch := NewQualityPairFetcher(client)
	verify := func(got []byte) error {
		if !bytes.Equal(got, raw) {
			return quality.ErrMismatch
		}
		return nil
	}
	got, err := fetch.Fetch(ctx, key, []peer.ID{server.ID()}, verify)
	require.NoError(t, err)
	require.Equal(t, raw, got)
	_, err = fetch.Fetch(ctx, key, []peer.ID{server.ID()}, func([]byte) error { return quality.ErrMismatch })
	require.ErrorIs(t, err, quality.ErrMissing)
	other := key
	other.TRHash[0] ^= 1
	_, err = fetch.Fetch(ctx, other, []peer.ID{server.ID()}, verify)
	require.ErrorIs(t, err, quality.ErrMissing)
	other = key
	other.Partition++
	_, err = fetch.Fetch(ctx, other, []peer.ID{server.ID()}, verify)
	require.ErrorIs(t, err, quality.ErrMissing)
}

func TestQualityPairFrameRequiresCanonicalSingleBoundedMessage(t *testing.T) {
	key := QualityPairKey{Network: 3, Partition: 8, TRHash: sha256.Sum256([]byte("TR"))}
	request := qualityPairRequest{Version: 1, Key: key}
	raw, err := types.Cbor.Marshal(request)
	require.NoError(t, err)
	var back qualityPairRequest
	require.NoError(t, readQualityFrame(bytes.NewReader(frameMsg(raw)), &back, MaxQualityPairRequest))
	require.True(t, key.Equal(back.Key))
	require.Error(t, readQualityFrame(bytes.NewReader(append(frameMsg(raw), 0)), &back, MaxQualityPairRequest))
	require.Error(t, readQualityFrame(bytes.NewReader(frameMsg(make([]byte, MaxQualityPairRequest+1))), &back, MaxQualityPairRequest))
	noncanonical := append([]byte{0x98, 2}, raw[1:]...)
	require.ErrorIs(t, readQualityFrame(bytes.NewReader(frameMsg(noncanonical)), &back, MaxQualityPairRequest), quality.ErrCanonical)
}

func TestQualityPairFetchRedialsDisconnectedConfiguredSource(t *testing.T) {
	server := createPeer(t)
	net := server.Network().(*swarm.Swarm)
	listeners := net.ListenAddresses()
	configured := peer.AddrInfo{ID: server.ID(), Addrs: server.MultiAddresses()}
	net.ListenClose(listeners...)
	client := createBootstrappedPeer(t, []peer.AddrInfo{configured})
	raw := qualityFrameFixture(t)
	key := QualityPairKey{Network: 3, Partition: 8, TRHash: sha256.Sum256([]byte("restart TR"))}
	server.RegisterProtocolHandler(ProtocolQualityPair, NewQualityPairServer(func(k QualityPairKey) bool {
		return key.Equal(k)
	}, func(QualityPairKey) ([]byte, error) { return raw, nil }).Handler)
	fetcher := NewQualityPairFetcher(client)
	verify := func(got []byte) error {
		if !bytes.Equal(got, raw) {
			return quality.ErrMismatch
		}
		return nil
	}
	attempt := func() ([]byte, error) {
		return fetcher.Fetch(t.Context(), key, client.QualityPairPeers(nil), verify)
	}
	require.Empty(t, client.Network().Peers())
	require.Equal(t, []peer.ID{server.ID()}, client.QualityPairPeers(nil))
	_, err := attempt()
	require.ErrorIs(t, err, quality.ErrMissing)
	require.Empty(t, client.Network().Peers())
	// The same endpoint becomes reachable, without running BootstrapConnect.
	require.NoError(t, net.Listen(listeners...))
	require.Eventually(t, func() bool {
		got, err := attempt()
		return err == nil && bytes.Equal(got, raw)
	}, 15*time.Second, 500*time.Millisecond)
}
