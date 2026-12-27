package cmd

import (
	"context"
	"crypto/rand"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/crypto"
	libp2ppeer "github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/peerstore"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/shardnode"
	"github.com/unicitynetwork/bft-core/core/trustbase/mirror"
	"github.com/unicitynetwork/bft-core/core/trustbase/query"
	"github.com/unicitynetwork/bft-core/core/trustbase/store"
	testpeer "github.com/unicitynetwork/bft-core/internal/testutils/peer"
	"github.com/unicitynetwork/bft-core/internal/testutils/utbchain"
	"github.com/unicitynetwork/bft-go-base/types"
)

func followTestID(t *testing.T) libp2ppeer.ID {
	t.Helper()
	priv, _, err := crypto.GenerateEd25519Key(rand.Reader)
	require.NoError(t, err)
	id, err := libp2ppeer.IDFromPrivateKey(priv)
	require.NoError(t, err)
	return id
}

func TestRootFreeRoleDeniesKnownRootsWhileNonActive(t *testing.T) {
	shardBoot, genesisRoot, laterRoot, utbRoot := followTestID(t), followTestID(t), followTestID(t), followTestID(t)
	r := newRootFreeRole(true, []*types.RootTrustBaseV1{{RootNodes: []*types.NodeInfo{{NodeID: genesisRoot.String()}}}})
	revoked := 0
	r.setRevoke(func() { revoked++ })
	require.True(t, r.deny(genesisRoot), "before the role is known the node is non-active")
	require.False(t, r.deny(shardBoot), "a bootnode is not a root by being a bootnode")
	require.False(t, r.deny(laterRoot), "a root of a later epoch is unknown until its trust base is verified")
	r.addRoots(&types.RootTrustBaseV1{RootNodes: []*types.NodeInfo{{NodeID: laterRoot.String()}}})
	require.True(t, r.deny(laterRoot))
	r.addRootNodes([]*types.NodeInfo{{NodeID: utbRoot.String()}}) // an authenticated UTB entry's committee, before its Q3 activation
	require.True(t, r.deny(utbRoot))
	require.Equal(t, 2, revoked, "each newly learned committee revokes existing connections")
	r.addRootNodes([]*types.NodeInfo{{NodeID: utbRoot.String()}})
	require.Equal(t, 2, revoked, "nothing new, nothing revoked")

	member := false
	r.setRole(func() bool { return member })
	require.True(t, r.deny(genesisRoot))
	member = true
	require.False(t, r.deny(genesisRoot) || r.deny(laterRoot), "an active validator reaches its roots")

	off := newRootFreeRole(false, []*types.RootTrustBaseV1{{RootNodes: []*types.NodeInfo{{NodeID: genesisRoot.String()}}}})
	require.False(t, off.deny(genesisRoot), "without --follow-source nothing is refused")
}

// A root identity listed as a mirror or follow source is dropped at source selection, whatever the role.
func TestRootFreeRoleDropsRootsFromMirrorLists(t *testing.T) {
	epochRoot, mirror := followTestID(t), followTestID(t)
	r := newRootFreeRole(true, []*types.RootTrustBaseV1{{RootNodes: []*types.NodeInfo{{NodeID: epochRoot.String()}}}})
	r.setMirrors(func() []libp2ppeer.ID { return []libp2ppeer.ID{mirror, epochRoot, mirror} })
	require.Equal(t, []libp2ppeer.ID{mirror}, r.mirrorPeers())
	r.setRole(func() bool { return true })
	require.Equal(t, []libp2ppeer.ID{mirror}, r.mirrorPeers(), "an active node's mirrors are still non-root sources")
	require.Equal(t, []libp2ppeer.ID{mirror}, r.nonRoot([]libp2ppeer.ID{epochRoot, mirror}))
}

// bft-core#1309: a Q3-lane node with an archive runs the archive head follower without --follow-source (a joiner restored from a seed pin
// takes no root certificate while it is not active, so this is its only certificate source); a root-free follower runs it as before, and a
// node without an archive has nothing to follow it with.
func TestQ3NodesWithAnArchiveFollowArchiveHeadsWithoutFollowSource(t *testing.T) {
	require.True(t, followsArchiveHeads(false, true, true), "a Q3 joiner without --follow-source")
	require.True(t, followsArchiveHeads(true, true, true))
	require.True(t, followsArchiveHeads(true, false, true), "a root-free follower")
	require.False(t, followsArchiveHeads(false, false, true), "no role lease: the node subscribes to the roots")
	require.False(t, followsArchiveHeads(true, true, false), "no archive")
}

func TestCheckpointRestartHoldsTheShardRoleUntilAdmissionForItsRecoveredEpoch(t *testing.T) {
	runtimeEpoch := uint64(3)
	role := newShardRole(1, false, func() uint64 { return runtimeEpoch })
	role.checkpointHeld = true
	role.activationCompleted(3, true)
	require.True(t, role.checkpointStartPending())
	require.False(t, role.active(), "restoring the seated assignment does not release the startup hold")
	runtimeEpoch = 4
	role.activationCompleted(4, true)
	require.False(t, role.admitCheckpointStart(3), "an admission from before the activation cannot release the hold")
	require.False(t, role.active())
	require.True(t, role.admitCheckpointStart(4))
	require.True(t, role.active())
	role.assignmentInstalled(false)
	require.False(t, role.active(), "normal membership revocation still applies")
}

// The current entry can arrive before either missing predecessor. The existing shardnode gap
// test exercises that response. Here the background worker has to fetch both and the current entry.
func TestShardHistoryRepairsGapAcrossRoles(t *testing.T) {
	chain := utbchain.New(t, 4)
	for _, mode := range []string{"member", "follow-source", "restore", "promotion"} {
		t.Run(mode, func(t *testing.T) {
			client := testpeer.CreatePeer(t, testpeer.CreatePeerConfiguration(t))
			source := testpeer.CreatePeer(t, testpeer.CreatePeerConfiguration(t))
			client.Network().Peerstore().AddAddrs(source.ID(), source.MultiAddresses(), peerstore.PermanentAddrTTL)
			// The root and the shard have separate peer identities even when paired.
			mirror := testpeer.CreatePeer(t, testpeer.CreatePeerConfiguration(t))
			client.Network().Peerstore().AddAddrs(mirror.ID(), mirror.MultiAddresses(), peerstore.PermanentAddrTTL)
			committee := &types.RootTrustBaseV1{RootNodes: []*types.NodeInfo{{NodeID: source.ID().String()}}}
			role := newShardRole(1, mode == "member", nil)
			policy := newRootFreeRole(mode == "follow-source" || mode == "promotion", []*types.RootTrustBaseV1{committee})
			policy.setRole(role.active)
			boot := []libp2ppeer.AddrInfo{{ID: source.ID()}, {ID: mirror.ID()}}
			var validators []*types.NodeInfo
			var follow []libp2ppeer.ID
			if mode == "restore" {
				validators = []*types.NodeInfo{{NodeID: mirror.ID().String()}}
			}
			if mode == "follow-source" {
				follow = []libp2ppeer.ID{mirror.ID(), source.ID()}
			}
			peers, err := shardnode.NewActivePeers(client.ID(), validators)
			require.NoError(t, err)
			policy.setMirrors(q3MirrorPeers(peers, follow))
			store := chain.Store(t, 1)
			_, err = store.Append(chain.Entries[2])
			require.ErrorIs(t, err, utbstore.ErrGap)
			f, onGap := newShardHistory(store, client, policy, role, boot, chain.Genesis.NetworkID, nil)
			rootStore := chain.Store(t, 4)
			if mode == "member" {
				rootStore = chain.Store(t, 1)
			}
			server, err := gettrustbase.NewServer(rootStore, gettrustbase.Config{})
			require.NoError(t, err)
			server.Register(source)
			if mode == "restore" || mode == "follow-source" {
				mirror.RegisterProtocolHandler(utbmirror.Protocol, utbmirror.NewServer(chain.Store(t, 4)).Handler)
				require.Equal(t, []libp2ppeer.ID{mirror.ID()}, f.Mirrors())
				if mode == "follow-source" {
					require.Empty(t, f.Roots())
				}
			}
			f.Interval = time.Hour // the next round requires a wakeup
			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan error, 1)
			go func() { done <- f.Run(ctx) }()
			defer func() {
				cancel()
				require.NoError(t, <-done)
			}()
			if mode == "promotion" {
				require.Eventually(t, f.SourceUnavailable, 5*time.Second, 10*time.Millisecond)
				require.Empty(t, f.Roots())
				role.activationCompleted(4, true)
			}
			if mode == "member" {
				for _, raw := range chain.Entries {
					_, err := rootStore.Append(raw)
					require.NoError(t, err)
				}
				onGap(1, 4)
			}
			if mode == "member" || mode == "promotion" {
				require.Equal(t, []libp2ppeer.ID{source.ID()}, f.Roots())
			}
			require.Eventually(t, func() bool { return store.Tip().Epoch == 4 }, 5*time.Second, 10*time.Millisecond)
			require.Equal(t, chain.Store(t, 4).Tip(), store.Tip())
			require.Eventually(t, func() bool { return !f.SourceUnavailable() }, time.Second, 10*time.Millisecond)
		})
	}
}
