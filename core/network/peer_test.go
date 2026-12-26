package network

import (
	"context"
	"crypto/rand"
	"fmt"
	"log/slog"
	"math"
	"net"
	"slices"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/config"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	libp2pnetwork "github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/routing"
	"github.com/libp2p/go-libp2p/p2p/protocol/identify"
	ma "github.com/multiformats/go-multiaddr"
	manet "github.com/multiformats/go-multiaddr/net"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	test "github.com/unicitynetwork/bft-core/internal/testutils"
	"github.com/unicitynetwork/bft-core/internal/testutils/logger"
)

const randomTestAddressStr = "/ip4/127.0.0.1/tcp/0"

// --- discovery diagnostics (issue #100) --------------------------------------
//
// These tests assert an EXACT routing-table size, and until now a failure reported only
// "Condition never satisfied": no routing-table membership, no connection state, nothing to
// distinguish "the peer was never reached" from "the table converged to a different size".
// #100 asks that the negative case show routing/connection/query state, so every wait below goes
// through requireRoutingTable, which dumps that state on failure.

// peerLabel gives short, stable names to the peers a test cares about, so a dump reads as
// "bootstrap, peer1, peer2" rather than as base58 keys.
type peerLabel struct {
	id   peer.ID
	name string
}

func shortID(id peer.ID) string {
	s := id.String()
	if len(s) > 8 {
		return s[len(s)-8:]
	}
	return s
}

// describePeer renders everything that decides whether the assertion below can ever hold.
func describePeer(p *Peer, name string, known []peerLabel) string {
	rt := p.dht.RoutingTable()
	members := rt.ListPeers()
	seen := make(map[peer.ID]bool, len(members))
	for _, m := range members {
		seen[m] = true
	}

	var b strings.Builder
	fmt.Fprintf(&b, "  %s (%s): routingTable size=%d mode=%v\n", name, shortID(p.host.ID()), rt.Size(), p.dht.Mode())
	for _, m := range members {
		label := shortID(m)
		for _, k := range known {
			if k.id == m {
				label = k.name + "/" + shortID(m)
			}
		}
		fmt.Fprintf(&b, "      in table: %s connectedness=%v\n", label, p.host.Network().Connectedness(m))
	}
	// An expected peer that is absent from the table is the interesting case: say whether we are
	// even connected to it, which separates "never dialled" from "dialled but not admitted".
	for _, k := range known {
		if k.id == p.host.ID() || seen[k.id] {
			continue
		}
		fmt.Fprintf(&b, "      MISSING:  %s/%s connectedness=%v addrsKnown=%d\n",
			k.name, shortID(k.id), p.host.Network().Connectedness(k.id), len(p.host.Peerstore().Addrs(k.id)))
	}
	// Peers this host is connected to but which are NOT in its routing table, and peers in the
	// table that no test created: either one means this test is not running in isolation.
	for _, c := range p.host.Network().Peers() {
		if !seen[c] {
			fmt.Fprintf(&b, "      connected but not in table: %s\n", shortID(c))
		}
	}
	return b.String()
}

// requireRoutingTable waits for p's routing table to reach exactly want entries, and on failure
// prints the routing/connection state of every peer the test knows about.
func requireRoutingTable(t *testing.T, p *Peer, name string, want int, budget time.Duration, all map[string]*Peer) {
	t.Helper()
	known := make([]peerLabel, 0, len(all))
	for n, q := range all {
		known = append(known, peerLabel{id: q.host.ID(), name: n})
	}
	sort.Slice(known, func(i, j int) bool { return known[i].name < known[j].name })

	if assert.Eventually(t, func() bool { return p.dht.RoutingTable().Size() == want }, budget, test.WaitTick) {
		return
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s routing table never reached exactly %d entries within %s\n", name, want, budget)
	for _, k := range known {
		b.WriteString(describePeer(all[k.name], k.name, known))
	}
	t.Fatal(b.String())
}

func TestNewPeer_PeerConfigurationIsNil(t *testing.T) {
	p, err := NewPeer(context.Background(), nil, nil, nil)
	require.ErrorIs(t, err, ErrPeerConfigurationIsNil)
	require.Nil(t, p)
}

func TestNewPeer_NewPeerCanBeCreated(t *testing.T) {
	p := createPeer(t)
	require.NotNil(t, p)
	require.NotNil(t, p.ID())
	require.True(t, len(p.MultiAddresses()) > 0)
	require.Equal(t, 1, len(p.host.Peerstore().Peers()))
}

func TestPeerConnectionsPerIP(t *testing.T) {
	// Reserve real libp2p scopes without dialing. Keep them open together.
	reserve := func(rm libp2pnetwork.ResourceManager, ip net.IP, dir libp2pnetwork.Direction) error {
		t.Helper()
		addr, err := manet.FromIP(ip)
		require.NoError(t, err)
		scope, err := rm.OpenConnection(dir, false, addr)
		if err == nil {
			t.Cleanup(scope.Done)
		}
		return err
	}
	in, out := libp2pnetwork.DirInbound, libp2pnetwork.DirOutbound
	first, second := net.IPv4(192, 0, 2, 1), net.IPv4(192, 0, 2, 2)
	p := createPeer(t)
	require.Equal(t, 64, p.conf.MaxConnectionsPerIP)
	for range 6 {
		require.NoError(t, reserve(p.host.Network().ResourceManager(), first, in))
		require.NoError(t, reserve(p.host.Network().ResourceManager(), first, out))
	}

	rm, err := newPeerResourceManager(1)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, rm.Close()) })
	require.NoError(t, reserve(rm, first, in))
	require.ErrorContains(t, reserve(rm, first, out), "connections per ip limit exceeded")
	require.NoError(t, reserve(rm, second, out))
	for range 2 {
		require.NoError(t, reserve(rm, net.IPv4(127, 0, 0, 1), in))
		require.NoError(t, reserve(rm, net.IPv6loopback, out))
	}

	// Eight distinct /56s fill one /48. A different address in an
	// occupied /56 shares its budget even before the /48 fills.
	ip := net.IP{0x20, 0x01, 0x0d, 0xb8, 15: 1}
	require.NoError(t, reserve(rm, ip, in))
	ip[15]++
	require.ErrorContains(t, reserve(rm, ip, out), "connections per ip limit exceeded")
	for ip[6] = 1; ip[6] < 8; ip[6]++ {
		require.NoError(t, reserve(rm, ip, in))
	}
	require.ErrorContains(t, reserve(rm, ip, in), "connections per ip limit exceeded")
}

func TestInvalidMaxConnectionsPerIP(t *testing.T) {
	for _, limit := range []int{0, -1, math.MaxInt/8 + 1} {
		_, err := newPeerResourceManager(limit)
		require.ErrorContains(t, err, "max-connections-per-ip")
	}
}

func TestNewPeer_InvalidPrivateKey(t *testing.T) {
	conf := &PeerConfiguration{
		KeyPair: &PeerKeyPair{
			PrivateKey: test.RandomBytes(30),
		},
	}

	_, err := NewPeer(context.Background(), conf, logger.New(t), nil)
	require.ErrorContains(t, err, "invalid private key: expected secp256k1 data size to be 32")
}

func TestNewPeer_InvalidPublicKey(t *testing.T) {
	privKey, _, _ := crypto.GenerateSecp256k1Key(rand.Reader)
	privKeyBytes, _ := privKey.Raw()
	conf := &PeerConfiguration{
		KeyPair: &PeerKeyPair{
			PrivateKey: privKeyBytes,
			PublicKey:  test.RandomBytes(30),
		},
	}
	_, err := NewPeer(context.Background(), conf, logger.New(t), nil)
	require.ErrorContains(t, err, "invalid public key: malformed public key: invalid length: 30")
}

func TestNewPeer_LoadsKeyPairCorrectly(t *testing.T) {
	privateKey, pubKey, _ := crypto.GenerateSecp256k1Key(rand.Reader)
	keyBytes, err := privateKey.Raw()
	require.NoError(t, err)
	pubKeyBytes, err := pubKey.Raw()
	require.NoError(t, err)
	conf := &PeerConfiguration{
		KeyPair: &PeerKeyPair{
			PrivateKey: keyBytes,
			PublicKey:  pubKeyBytes,
		},
		Address:             randomTestAddressStr,
		MaxConnectionsPerIP: DefaultMaxConnectionsPerIP,
	}
	peer, err := NewPeer(context.Background(), conf, logger.New(t), nil)
	require.NoError(t, err)
	defer func() { require.NoError(t, peer.Close()) }()
	p := peer.host.Peerstore().PeersWithKeys()[0]
	pub, _ := p.ExtractPublicKey()
	raw, _ := pub.Raw()
	require.Equal(t, pubKeyBytes, raw)
	// test stringer
	idStr := peer.ID().String()
	require.EqualValues(t, fmt.Sprintf("NodeID:%s*%s", idStr[:2], idStr[len(idStr)-6:]), peer.String())
	pubKeyFromID, err := peer.ID().ExtractPublicKey()
	require.NoError(t, err)
	require.Equal(t, pubKey, pubKeyFromID)
}

func TestBootstrapNodes(t *testing.T) {
	log := logger.New(t)
	// Scoped, not Background: the DHT and its background workers are built from this context
	// (NewPeer passes it to newDHT), so a package-lifetime context leaves them running after the
	// test returns. Cancelling on cleanup bounds them to the test that created them (#100).
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	bootStrapPeerConf, err := NewPeerConfiguration(randomTestAddressStr, nil, generateKeyPair(t), nil, nil)
	require.NoError(t, err)

	bootstrapNode, err := NewPeer(ctx, bootStrapPeerConf, log, nil)
	require.NoError(t, err)
	// The bootstrap node was created and never closed, unlike peer1/peer2 (#100 item 2). A leaked
	// libp2p host keeps its listener, its peerstore and its DHT workers alive for the rest of the
	// package run.
	t.Cleanup(func() { _ = bootstrapNode.Close() })
	bootstrapNodeAddrInfo := []peer.AddrInfo{{ID: bootstrapNode.ID(), Addrs: bootstrapNode.MultiAddresses()}}

	peerConf1, err := NewPeerConfiguration(randomTestAddressStr, nil, generateKeyPair(t), bootstrapNodeAddrInfo, nil)
	require.NoError(t, err)

	peer1, err := NewPeer(ctx, peerConf1, log, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = peer1.Close() })

	all := map[string]*Peer{"bootstrap": bootstrapNode, "peer1": peer1}
	requireRoutingTable(t, peer1, "peer1", 1, test.WaitDuration, all)
	// peer2 learns peer1 from the bootstrap node's routing table when it joins, so the bootstrap node must hold
	// peer1 by then (it adds it after its own liveness query, independently of peer1 adding it).
	requireRoutingTable(t, bootstrapNode, "bootstrap", 1, test.WaitDuration, all)

	peerConf2, err := NewPeerConfiguration(randomTestAddressStr, nil, generateKeyPair(t), bootstrapNodeAddrInfo, nil)
	require.NoError(t, err)

	peer2, err := NewPeer(ctx, peerConf2, log, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = peer2.Close() })
	all["peer2"] = peer2

	requireRoutingTable(t, peer2, "peer2", 2, test.WaitDuration, all)
	requireRoutingTable(t, peer1, "peer1", 2, test.WaitDuration, all)
	require.Eventually(t, func() bool { return peer2.dht.RoutingTable().Find(peer1.dht.Host().ID()) != "" }, test.WaitDuration, test.WaitTick)
	require.Eventually(t, func() bool { return peer1.dht.RoutingTable().Find(peer2.dht.Host().ID()) != "" }, test.WaitDuration, test.WaitTick)
}

// A host whose start is slow must still be added to its bootstrap node's routing table (#1485). The AddrsFactory runs before
// the host's identify service starts; stalling its first call 500 ms there is the window in which a DHT that dials from inside
// libp2p.New reaches the bootstrap node before the handler exists (the bootstrap node's identify request then fails and is not
// repeated). The listeners open only after the start, so the peer announces a fixed address to have one during the window. Without the fix the bootstrap node did not hold the peer after 8 s.
func TestBootstrapNodeAddsAPeerWhoseHostStartsSlowly(t *testing.T) {
	log := logger.New(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	bootConf, err := NewPeerConfiguration(randomTestAddressStr, nil, generateKeyPair(t), nil, nil)
	require.NoError(t, err)
	bootstrapNode, err := NewPeer(ctx, bootConf, log, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = bootstrapNode.Close() })
	boot := []peer.AddrInfo{{ID: bootstrapNode.ID(), Addrs: bootstrapNode.MultiAddresses()}}

	conf, err := NewPeerConfiguration(randomTestAddressStr, nil, generateKeyPair(t), boot, nil)
	require.NoError(t, err)
	var stalled atomic.Bool
	announced := ma.StringCast("/ip4/127.0.0.1/tcp/4001")
	slow := libp2p.AddrsFactory(func([]ma.Multiaddr) []ma.Multiaddr {
		if stalled.CompareAndSwap(false, true) {
			time.Sleep(500 * time.Millisecond)
		}
		return []ma.Multiaddr{announced}
	})
	p, err := newPeer(ctx, conf, log, nil, slow)
	require.NoError(t, err)
	t.Cleanup(func() { _ = p.Close() })
	require.True(t, stalled.Load(), "the start was not stalled: the test no longer covers the window")

	all := map[string]*Peer{"bootstrap": bootstrapNode, "peer": p}
	requireRoutingTable(t, bootstrapNode, "bootstrap", 1, test.WaitDuration, all)
	require.NotEmpty(t, bootstrapNode.dht.RoutingTable().Find(p.ID()))
}

// Observe the TCP listen event at the startup boundary, before the swarm starts
// accepting connections. At that point a dial may already queue on the socket.
func TestNewPeerRegistersIdentifyBeforeListening(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), test.WaitDuration)
	defer cancel()
	log := logger.New(t)
	bootConf, err := NewPeerConfiguration(randomTestAddressStr, nil, generateKeyPair(t), nil, nil)
	require.NoError(t, err)

	var listened, identifyReady atomic.Bool
	observeListen := func(cfg *config.Config) error {
		makeRouting := cfg.Routing
		cfg.Routing = func(h host.Host) (routing.PeerRouting, error) {
			h.Network().Notify(&libp2pnetwork.NotifyBundle{
				ListenF: func(_ libp2pnetwork.Network, addr ma.Multiaddr) {
					if _, err := addr.ValueForProtocol(ma.P_TCP); err == nil {
						identifyReady.Store(slices.Contains(h.Mux().Protocols(), identify.ID))
						listened.Store(true)
					}
				},
			})
			return makeRouting(h)
		}
		return nil
	}
	boot, err := newPeer(ctx, bootConf, log, nil, observeListen)
	require.NoError(t, err)
	t.Cleanup(func() { _ = boot.Close() })
	require.True(t, listened.Load(), "the test must observe the TCP listener opening")
	require.True(t, identifyReady.Load(), "an inbound connection can arrive before identify starts")
	require.NotEmpty(t, boot.MultiAddresses(), "listen addresses are published before NewPeer returns")

	followerConf, err := NewPeerConfiguration(randomTestAddressStr, nil, generateKeyPair(t),
		[]peer.AddrInfo{{ID: boot.ID(), Addrs: boot.MultiAddresses()}}, nil)
	require.NoError(t, err)
	follower, err := NewPeer(ctx, followerConf, log, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = follower.Close() })
	require.Eventually(t, func() bool {
		return follower.dht.RoutingTable().Find(boot.ID()) == boot.ID() &&
			boot.dht.RoutingTable().Find(follower.ID()) == follower.ID()
	}, test.WaitDuration, test.WaitTick, "a normal bootstrap must populate both routing tables")
}

// A stream opened by peer ID as soon as NewPeer returns, without BootstrapConnect, reaches a bootstrap peer: its addresses are in the
// peerstore before NewPeer returns (they were, when the DHT dialed from inside libp2p.New). Without them the routed host asks the
// still empty DHT and fails with "failed to find any peer in table".
func TestNewPeerKnowsItsBootstrapPeersAddressesOnReturn(t *testing.T) {
	log := logger.New(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	const proto = "/test/bootstrap-stream/1"
	bootConf, err := NewPeerConfiguration(randomTestAddressStr, nil, generateKeyPair(t), nil, nil)
	require.NoError(t, err)
	bootstrapNode, err := NewPeer(ctx, bootConf, log, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = bootstrapNode.Close() })
	bootstrapNode.RegisterProtocolHandler(proto, func(s libp2pnetwork.Stream) { _ = s.Close() })
	boot := []peer.AddrInfo{{ID: bootstrapNode.ID(), Addrs: bootstrapNode.MultiAddresses()}}

	for i := 0; i < 5; i++ { // each host races its own DHT goroutine
		conf, err := NewPeerConfiguration(randomTestAddressStr, nil, generateKeyPair(t), boot, nil)
		require.NoError(t, err)
		p, err := NewPeer(ctx, conf, log, nil)
		require.NoError(t, err)
		require.NotEmpty(t, p.host.Peerstore().Addrs(bootstrapNode.ID()), "the bootstrap peer's address is known on return")
		s, err := p.host.NewStream(ctx, bootstrapNode.ID(), proto)
		require.NoError(t, err)
		_ = s.Close()
		require.NoError(t, p.Close())
	}
}

func TestBootstrap_OneBootStrapConnectionFails_StillOK(t *testing.T) {
	const wait = 2 * test.WaitDuration
	log := logger.New(t)
	ctx := t.Context()
	bootStrapPeer1Conf, err := NewPeerConfiguration(randomTestAddressStr, nil, generateKeyPair(t), nil, nil)
	require.NoError(t, err)
	bootstrap1NodeAddr, err := ma.NewMultiaddr("/ip4/127.0.0.2/tcp/10")
	require.NoError(t, err)

	bootStrapPeer2Conf, err := NewPeerConfiguration(randomTestAddressStr, nil, generateKeyPair(t), nil, nil)
	require.NoError(t, err)
	bootstrapNode2, err := NewPeer(ctx, bootStrapPeer2Conf, log, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = bootstrapNode2.Close() }) // was leaked (#100)
	// set bootstrap info
	bootstrapNodeAddrInfo := []peer.AddrInfo{
		{ID: bootStrapPeer1Conf.ID, Addrs: []ma.Multiaddr{bootstrap1NodeAddr}},
		{ID: bootstrapNode2.ID(), Addrs: bootstrapNode2.MultiAddresses()},
	}

	peerConf1, err := NewPeerConfiguration(randomTestAddressStr, nil, generateKeyPair(t), bootstrapNodeAddrInfo, nil)
	require.NoError(t, err)

	peer1, err := NewPeer(ctx, peerConf1, log, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = peer1.Close() })
	all := map[string]*Peer{"bootstrap": bootstrapNode2, "peer1": peer1}
	requireRoutingTable(t, peer1, "peer1", 1, wait, all)
	requireRoutingTable(t, bootstrapNode2, "bootstrap", 1, wait, all)
	require.Equal(t, bootstrapNode2.ID(), peer1.dht.RoutingTable().Find(bootstrapNode2.ID()))

	peerConf2, err := NewPeerConfiguration(randomTestAddressStr, nil, generateKeyPair(t), bootstrapNodeAddrInfo, nil)
	require.NoError(t, err)

	peer2, err := NewPeer(ctx, peerConf2, log, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = peer2.Close() })
	all["peer2"] = peer2
	peer1Addrs, peer2Addrs := peer1.MultiAddresses(), peer2.MultiAddresses()
	require.NotEmpty(t, peer1Addrs)
	require.NotEmpty(t, peer2Addrs)
	requireRoutingTable(t, bootstrapNode2, "bootstrap", 2, wait, all)
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		assert.Equal(c, bootstrapNode2.ID(), peer2.dht.RoutingTable().Find(bootstrapNode2.ID()), "peer2 reached the healthy bootstrap")
		assert.Subset(c, bootstrapNode2.host.Peerstore().Addrs(peer1.ID()), peer1Addrs, "the bootstrap knows peer1's advertised addresses")
		assert.Subset(c, bootstrapNode2.host.Peerstore().Addrs(peer2.ID()), peer2Addrs, "the bootstrap knows peer2's advertised addresses")
	}, wait, test.WaitTick)

	// An automatic refresh can run before the bootstrap has both peers' addresses. Once
	// both peers can route through the bootstrap, exercise discovery on demand.
	lookupCtx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	closest, err := peer2.dht.GetClosestPeers(lookupCtx, string(peer1.ID()))
	require.NoError(t, err)
	require.Contains(t, closest, peer1.ID())
	closest, err = peer1.dht.GetClosestPeers(lookupCtx, string(peer2.ID()))
	require.NoError(t, err)
	require.Contains(t, closest, peer2.ID())

	requireRoutingTable(t, peer2, "peer2", 2, wait, all)
	requireRoutingTable(t, peer1, "peer1", 2, wait, all)
	require.ElementsMatch(t, []peer.ID{bootstrapNode2.ID(), peer1.ID()}, peer2.dht.RoutingTable().ListPeers())
	require.ElementsMatch(t, []peer.ID{bootstrapNode2.ID(), peer2.ID()}, peer1.dht.RoutingTable().ListPeers())
}

func TestBootstrap_AllConnectionsFail(t *testing.T) {
	log := logger.New(t)
	ctx := context.Background()
	bootStrapPeer1Conf, err := NewPeerConfiguration(randomTestAddressStr, nil, generateKeyPair(t), nil, nil)
	require.NoError(t, err)
	addr, err := ma.NewMultiaddr("/ip4/127.0.0.2/tcp/10")
	require.NoError(t, err)

	bootstrapNodeAddrInfo := []peer.AddrInfo{{ID: bootStrapPeer1Conf.ID, Addrs: []ma.Multiaddr{addr}}}

	peerConf1, err := NewPeerConfiguration(randomTestAddressStr, nil, generateKeyPair(t), bootstrapNodeAddrInfo, nil)
	require.NoError(t, err)

	peer1, err := NewPeer(ctx, peerConf1, log, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = peer1.Close() }) // was leaked (#100)
	require.NotNil(t, peer1)
	err = peer1.BootstrapConnect(ctx, log)
	require.ErrorContains(t, err, fmt.Sprintf("failed to bootstrap: failed to dial: failed to dial %s: all dials failed", bootStrapPeer1Conf.ID))
}

func TestBootstrapConnect_OnlySelf(t *testing.T) {
	log := logger.New(t)
	ctx := context.Background()

	bootnode1AddrStr := randomTestAddressStr
	bootnode1Addr, err := ma.NewMultiaddr(bootnode1AddrStr)
	require.NoError(t, err)
	bootnode1KeyPair := generateKeyPair(t)
	bootnode1Conf, err := NewPeerConfiguration(bootnode1AddrStr, nil, bootnode1KeyPair, nil, nil)
	require.NoError(t, err)

	bootstrapNodeAddrInfo := []peer.AddrInfo{{ID: bootnode1Conf.ID, Addrs: []ma.Multiaddr{bootnode1Addr}}}

	peerConf, err := NewPeerConfiguration(bootnode1AddrStr, nil, bootnode1KeyPair, bootstrapNodeAddrInfo, nil)
	require.NoError(t, err)
	// Create the test peer
	testPeer, err := NewPeer(ctx, peerConf, log, nil)
	require.NoError(t, err)
	defer func() { require.NoError(t, testPeer.Close()) }()

	// Attempt to bootstrap connect
	err = testPeer.BootstrapConnect(ctx, log)
	require.NoError(t, err)
}

func TestBootstrapConnect_BootnodeIgnoresConnectionFailure(t *testing.T) {
	log := logger.New(t)
	ctx := context.Background()

	bootnode1AddrStr := randomTestAddressStr
	bootnode1Addr, err := ma.NewMultiaddr(bootnode1AddrStr)
	require.NoError(t, err)
	bootnode1KeyPair := generateKeyPair(t)
	bootnode1Conf, err := NewPeerConfiguration(bootnode1AddrStr, nil, bootnode1KeyPair, nil, nil)
	require.NoError(t, err)

	bootnode2AddrStr := "/ip4/127.0.0.2/tcp/10"
	bootnode2Addr, err := ma.NewMultiaddr(bootnode2AddrStr)
	require.NoError(t, err)
	bootnode2Conf, err := NewPeerConfiguration(bootnode2AddrStr, nil, generateKeyPair(t), nil, nil)
	require.NoError(t, err)

	bootstrapNodeAddrInfo := []peer.AddrInfo{
		{ID: bootnode1Conf.ID, Addrs: []ma.Multiaddr{bootnode1Addr}},
		{ID: bootnode2Conf.ID, Addrs: []ma.Multiaddr{bootnode2Addr}},
	}

	peerConf, err := NewPeerConfiguration(bootnode1AddrStr, nil, bootnode1KeyPair, bootstrapNodeAddrInfo, nil)
	require.NoError(t, err)
	// Create the test peer
	testPeer, err := NewPeer(ctx, peerConf, log, nil)
	require.NoError(t, err)
	defer func() { require.NoError(t, testPeer.Close()) }()

	// Attempt to bootstrap connect
	err = testPeer.BootstrapConnect(ctx, log)
	require.NoError(t, err)
}

func TestProvidesAndDiscoverNodes(t *testing.T) {
	log := logger.New(t)
	// No TCP port reuse (#933): with it every dial leaves from the host's listen port, so when two of these hosts dial each other at the same moment (the DHT's
	// gossip dial and the explicit Connect below do) the two connects become ONE TCP connection by simultaneous open, both ends play the TLS client, both dials fail
	// and the explicit Connect then fails with "dial backoff". See TestCrossingConnectsFailWithPortReuse.
	// See TestBootstrapNodes: scoped so the DHT workers built from this context do not outlive
	// the test (#100 item 2).
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	bootStrapPeerConf, err := NewPeerConfiguration(randomTestAddressStr, nil, generateKeyPair(t), nil, nil)
	require.NoError(t, err)
	bootstrapNode, err := newPeer(ctx, bootStrapPeerConf, log, nil, noTCPPortReuse)
	require.NoError(t, err)
	t.Cleanup(func() { _ = bootstrapNode.Close() }) // was leaked
	bootstrapNodeAddrInfo := []peer.AddrInfo{{ID: bootstrapNode.ID(), Addrs: bootstrapNode.MultiAddresses()}}

	peerConf1, err := NewPeerConfiguration(randomTestAddressStr, nil, generateKeyPair(t), bootstrapNodeAddrInfo, nil)
	require.NoError(t, err)
	peer1, err := newPeer(ctx, peerConf1, log, nil, noTCPPortReuse)
	require.NoError(t, err)
	t.Cleanup(func() { _ = peer1.Close() })

	all := map[string]*Peer{"bootstrap": bootstrapNode, "peer1": peer1}
	requireRoutingTable(t, peer1, "peer1", 1, test.WaitDuration, all)

	peerConf2, err := NewPeerConfiguration(randomTestAddressStr, nil, generateKeyPair(t), bootstrapNodeAddrInfo, nil)
	require.NoError(t, err)
	peer2, err := newPeer(ctx, peerConf2, log, nil, noTCPPortReuse)
	require.NoError(t, err)
	t.Cleanup(func() { _ = peer2.Close() })
	all["peer2"] = peer2

	peerConf3, err := NewPeerConfiguration(randomTestAddressStr, nil, generateKeyPair(t), bootstrapNodeAddrInfo, nil)
	require.NoError(t, err)
	peer3, err := newPeer(ctx, peerConf3, log, nil, noTCPPortReuse)
	require.NoError(t, err)
	t.Cleanup(func() { _ = peer3.Close() })
	all["peer3"] = peer3

	// peer1 and peer2 were already up when peer3 joined, so neither learns about it
	// from its own bootstrap - it has to reach them through the bootstrap node's
	// gossip, and how long that takes is a property of the machine, not of the code
	// under test. At 2*WaitDuration this was an 8s coin flip on a loaded runner: it
	// is the "discovery timeout" recorded against F1 (#9), and it failed again in run
	// 34105234592 while the identical job on the same commit passed.
	//
	// The budget is raised rather than the wait made active: dht.RefreshRoutingTable
	// does force the lookup, but the queries it spawns outlive the test and log
	// through newDHT's routing-table callback after it completes, which panics the
	// package the same way the Subscriptions leak did. Nothing here is asserting how
	// *fast* discovery converges, only that it does, so waiting longer costs a slow
	// machine some seconds and costs a fast one nothing.
	//
	// Raising the budget was still not enough (bft-core#519: peer2 and peer3 knew each other's address after 32 s and had not
	// dialled). What this test is about is Advertise and Discover over a populated routing table, not how the DHT's gossip comes to
	// dial a peer it has heard of. So the peers that have not met are connected explicitly: a DHT peer is added to the routing table
	// when its connection is identified, which is an event, not a wait on gossip. The wait below then only covers that event.
	for _, pair := range [][2]*Peer{{peer3, peer1}, {peer3, peer2}, {peer2, peer1}} {
		require.NoError(t, pair[0].host.Connect(ctx, peer.AddrInfo{ID: pair[1].ID(), Addrs: pair[1].MultiAddresses()}))
	}
	requireRoutingTable(t, peer2, "peer2", 3, 8*test.WaitDuration, all)
	requireRoutingTable(t, peer1, "peer1", 3, 8*test.WaitDuration, all)
	requireRoutingTable(t, peer3, "peer3", 3, 8*test.WaitDuration, all)
	testTopic := "ab/test/test_topic"
	require.NoError(t, peer2.Advertise(ctx, testTopic))
	require.NoError(t, peer1.Advertise(ctx, testTopic))

	// discover peers with the topic
	peerChan, err := peer3.Discover(ctx, testTopic)
	require.NoError(t, err)
	peers := make([]peer.AddrInfo, 0, 2)
	for p := range peerChan {
		peers = append(peers, p)
	}
	require.Contains(t, peers, peer.AddrInfo{ID: peer1.ID(), Addrs: peer1.MultiAddresses()})
	require.Contains(t, peers, peer.AddrInfo{ID: peer2.ID(), Addrs: peer2.MultiAddresses()})
	require.Len(t, peers, 2)
}

func TestAnnounceAddrs(t *testing.T) {
	ctx := context.Background()
	announceAddrs := []string{
		"/ip4/203.0.113.1/tcp/4001",
		"/ip4/203.0.113.1/tcp/4002",
	}
	conf, err := NewPeerConfiguration(randomTestAddressStr, announceAddrs, generateKeyPair(t), nil, nil)
	require.NoError(t, err)

	peer1, err := NewPeer(ctx, conf, logger.New(t), nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = peer1.Close() }) // was leaked (#100)

	actualAddrs := peer1.host.Addrs()
	require.Len(t, actualAddrs, 2)
	require.Equal(t, announceAddrs[0], actualAddrs[0].String())
	require.Equal(t, announceAddrs[1], actualAddrs[1].String())
}

/*
createPeer returns new Peer configured with random port on localhost and registers
cleanup for it (ie in the end of the test peer.Close is called).
*/
func createPeer(t *testing.T) *Peer {
	return createBootstrappedPeer(t, nil)
}

func createBootstrappedPeer(t *testing.T, bootstrapPeers []peer.AddrInfo) *Peer {
	keyPair := generateKeyPair(t)
	peerConf, err := NewPeerConfiguration(randomTestAddressStr, nil, keyPair, bootstrapPeers, nil)
	require.NoError(t, err)

	p, err := NewPeer(context.Background(), peerConf, logger.New(t), nil)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, p.Close()) })
	return p
}

func generateKeyPair(t *testing.T) *PeerKeyPair {
	privateKey, publicKey, err := crypto.GenerateSecp256k1Key(rand.Reader)
	require.NoError(t, err)
	privateKeyBytes, err := privateKey.Raw()
	require.NoError(t, err)
	publicKeyBytes, err := publicKey.Raw()
	require.NoError(t, err)

	return &PeerKeyPair{
		PublicKey:  publicKeyBytes,
		PrivateKey: privateKeyBytes,
	}
}

// A bootstrap peer that accepts the TCP connection and then says nothing: a dial to it hangs until libp2p's dial timeout.
func silentBootstrapPeer(t *testing.T) peer.AddrInfo {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	accepted := make(chan net.Conn, 100)
	go func() {
		defer close(accepted)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			accepted <- conn
		}
	}()
	t.Cleanup(func() {
		_ = listener.Close()
		for conn := range accepted {
			_ = conn.Close()
		}
	})
	addr, err := manet.FromNetAddr(listener.Addr())
	require.NoError(t, err)
	conf, err := NewPeerConfiguration(randomTestAddressStr, nil, generateKeyPair(t), nil, nil)
	require.NoError(t, err)
	return peer.AddrInfo{ID: conf.ID, Addrs: []ma.Multiaddr{addr}}
}

func dialingPeer(t *testing.T, ctx context.Context, retries int, bootstrap ...peer.AddrInfo) *Peer {
	conf, err := NewPeerConfiguration(randomTestAddressStr, nil, generateKeyPair(t), bootstrap, &BootstrapConnectRetry{Count: retries, Delay: 1})
	require.NoError(t, err)
	p, err := NewPeer(ctx, conf, logger.New(t), nil)
	require.NoError(t, err)
	return p
}

func addrInfo(p *Peer) peer.AddrInfo {
	return peer.AddrInfo{ID: p.ID(), Addrs: p.MultiAddresses()}
}

// bootstrapConnectWithin bounds a BootstrapConnect call so a regression that makes it wait for a silent peer fails with a message
// instead of hanging until the package test timeout.
func bootstrapConnectWithin(t *testing.T, limit time.Duration, p *Peer, ctx context.Context, log *slog.Logger) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- p.BootstrapConnect(ctx, log) }()
	select {
	case err := <-done:
		return err
	case <-time.After(limit):
		t.Fatalf("BootstrapConnect did not return within %s while one bootstrap peer was connected", limit)
		return nil
	}
}

// requireDialsEnd fails if a bootstrap dial goroutine of p is still running after wait.
func requireDialsEnd(t *testing.T, p *Peer, wait time.Duration) {
	require.Positive(t, wait)
	ended := make(chan struct{})
	go func() {
		p.dials.Wait()
		close(ended)
	}()
	select {
	case <-ended:
	case <-time.After(wait):
		t.Fatal("bootstrap dials are still running")
	}
}

func TestBootstrapConnect_DoesNotWaitForASilentPeer(t *testing.T) {
	ctx := context.Background()
	live := createPeer(t)
	// with unlimited retries the silent peer is never given up on
	p := dialingPeer(t, ctx, -1, silentBootstrapPeer(t), addrInfo(live))

	start := time.Now()
	require.NoError(t, bootstrapConnectWithin(t, 10*time.Second, p, ctx, logger.New(t)))
	require.Less(t, time.Since(start), 10*time.Second)
	require.Equal(t, libp2pnetwork.Connected, p.Network().Connectedness(live.ID()))

	// Close ends the dial that is still under way
	require.NoError(t, p.Close())
	requireDialsEnd(t, p, time.Second)
	require.ErrorContains(t, p.BootstrapConnect(ctx, logger.New(t)), "peer is closed")
}

func TestBootstrapConnect_ContextEndsTheDialing(t *testing.T) {
	live := createPeer(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	p := dialingPeer(t, context.Background(), -1, silentBootstrapPeer(t), addrInfo(live))
	defer func() { require.NoError(t, p.Close()) }()

	require.NoError(t, bootstrapConnectWithin(t, 10*time.Second, p, ctx, logger.New(t)))
	cancel()
	requireDialsEnd(t, p, 10*time.Second)
}

func TestBootstrapConnect_AllFailAfterTheirRetries(t *testing.T) {
	ctx := context.Background()
	dead := func() peer.AddrInfo {
		conf, err := NewPeerConfiguration(randomTestAddressStr, nil, generateKeyPair(t), nil, nil)
		require.NoError(t, err)
		p, err := NewPeer(ctx, conf, logger.New(t), nil)
		require.NoError(t, err)
		info := addrInfo(p)
		require.NoError(t, p.Close())
		return info
	}
	first, second := dead(), dead()
	p := dialingPeer(t, ctx, 2, first, second)
	defer func() { require.NoError(t, p.Close()) }()

	err := p.BootstrapConnect(ctx, logger.New(t))
	require.ErrorContains(t, err, "failed to bootstrap")
	require.ErrorContains(t, err, first.ID.String())
	require.ErrorContains(t, err, second.ID.String())
	requireDialsEnd(t, p, time.Second)
}

func TestBootstrapConnect_PeerThatComesBackGetsConnected(t *testing.T) {
	ctx := context.Background()
	live := createPeer(t)
	// the late peer's address answers TCP and closes, so dials fail while the peer is not up yet
	keys := generateKeyPair(t)
	lateConf, err := NewPeerConfiguration(randomTestAddressStr, nil, keys, nil, nil)
	require.NoError(t, err)
	reject, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	attempts := make(chan struct{}, 10)
	go func() {
		for {
			conn, err := reject.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
			attempts <- struct{}{}
		}
	}()
	addr, err := manet.FromNetAddr(reject.Addr())
	require.NoError(t, err)
	p := dialingPeer(t, ctx, 1, addrInfo(live), peer.AddrInfo{ID: lateConf.ID, Addrs: []ma.Multiaddr{addr}})
	defer func() { require.NoError(t, p.Close()) }()
	p.slowBootstrapRetry = func() time.Duration { return 20 * time.Millisecond }

	require.NoError(t, p.BootstrapConnect(ctx, logger.New(t)))
	// the first try and its configured retry both failed before the late peer starts; the retry must not be swallowed by backoff
	for i := 0; i < 2; i++ {
		select {
		case <-attempts:
		case <-time.After(10 * time.Second):
			t.Fatal("the configured bootstrap retry did not reach the peer: libp2p dial backoff swallowed it")
		}
	}
	require.NoError(t, reject.Close())
	require.NotEqual(t, libp2pnetwork.Connected, p.Network().Connectedness(lateConf.ID))

	lateConf, err = NewPeerConfiguration(addr.String(), nil, keys, nil, nil)
	require.NoError(t, err)
	late, err := NewPeer(ctx, lateConf, logger.New(t), nil)
	require.NoError(t, err)
	defer func() { require.NoError(t, late.Close()) }()
	require.Eventually(t, func() bool { return p.Network().Connectedness(late.ID()) == libp2pnetwork.Connected },
		10*time.Second, 20*time.Millisecond)
}

func TestBootstrapConnectAll_WaitsForEveryPeer(t *testing.T) {
	ctx := context.Background()
	live := createPeer(t)
	keys := generateKeyPair(t)
	lateConf, err := NewPeerConfiguration(randomTestAddressStr, nil, keys, nil, nil)
	require.NoError(t, err)
	reject, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	attempts := make(chan struct{}, 10)
	go func() {
		for {
			conn, err := reject.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
			attempts <- struct{}{}
		}
	}()
	addr, err := manet.FromNetAddr(reject.Addr())
	require.NoError(t, err)
	p := dialingPeer(t, ctx, 5, addrInfo(live), peer.AddrInfo{ID: lateConf.ID, Addrs: []ma.Multiaddr{addr}})
	defer func() { require.NoError(t, p.Close()) }()

	done := make(chan error, 1)
	go func() { done <- p.BootstrapConnectAll(ctx, logger.New(t)) }()
	select {
	case <-attempts:
	case <-time.After(10 * time.Second):
		t.Fatal("the late bootstrap peer was not tried")
	}
	select {
	case err := <-done:
		t.Fatalf("BootstrapConnectAll returned before the late peer connected: %v", err)
	default:
	}
	require.NoError(t, reject.Close())
	lateConf, err = NewPeerConfiguration(addr.String(), nil, keys, nil, nil)
	require.NoError(t, err)
	late, err := NewPeer(ctx, lateConf, logger.New(t), nil)
	require.NoError(t, err)
	defer func() { require.NoError(t, late.Close()) }()

	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(15 * time.Second):
		t.Fatal("BootstrapConnectAll did not return after the late peer started")
	}
	require.Equal(t, libp2pnetwork.Connected, p.Network().Connectedness(live.ID()))
	require.Equal(t, libp2pnetwork.Connected, p.Network().Connectedness(late.ID()))
}
