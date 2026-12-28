package network

import (
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/peerstore"
	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/internal/testutils/messagecases"
	"github.com/unicitynetwork/bft-core/internal/testutils/observability"
)

// requireOnlyCompleteDelivered sends, for every message type, the malformed messages and then the complete one from out to the receiver:
// only the complete one arrives.
func requireOnlyCompleteDelivered(t *testing.T, cases []messagecases.Case, out *LibP2PNetwork, to peer.ID, received <-chan any) {
	t.Helper()
	send := func(t *testing.T, msg any, why string) {
		var err error
		require.Eventually(t, func() bool { // of some types one at a time is sent: this one waits for the one before
			err = out.Send(t.Context(), msg, to)
			return !errors.Is(err, ErrSendLimit)
		}, 30*time.Second, time.Millisecond, why)
		require.NoError(t, err, why)
	}
	for _, c := range cases {
		t.Run(c.Name, func(t *testing.T) {
			require.NoError(t, CheckStructure(c.Complete))
			require.NotEmpty(t, c.Malformed)
			for _, m := range c.Malformed {
				require.Error(t, CheckStructure(m.Msg), m.Why)
				send(t, m.Msg, m.Why)
			}
			send(t, c.Complete, "the complete message")
			want, err := messagecases.OverTheWire(c.Complete)
			require.NoError(t, err)
			select {
			case got := <-received:
				require.Equal(t, want, got, "only the complete message is delivered")
			case <-time.After(30 * time.Second):
				t.Fatal("the complete message was not delivered")
			}
			expectNone(t, received, 500*time.Millisecond, "a malformed message was delivered")
		})
	}
	expectNone(t, received, time.Second, "a malformed message was delivered late")
}

// A received message that lacks a part every message of its type has, or that carries an oversized identifier, is refused right after
// decoding: it is not queued, its stream is reset and its ingress reservation is released. The complete message that follows is delivered.
func TestMalformedRootConsensusMessagesAreRefusedAfterDecoding(t *testing.T) {
	f := newProposalIngressFixture(t)
	f.in.SetRootConsensusGate(f.gate)
	member, out := f.sender(t, true, true)
	f.gate.current = map[peer.ID]bool{member.ID(): true} // which alone forwards requests
	requireOnlyCompleteDelivered(t, messagecases.RootConsensus(), out, f.recv.ID(), f.in.ReceivedChannel())
	for _, b := range f.in.ingress {
		require.Eventually(t, func() bool { return b.Used() == 0 }, 5*time.Second, 10*time.Millisecond, "nothing stays reserved for a refused message")
	}
}

// The same for what a root receives from shard validators, and for what a shard node receives from a root.
func TestMalformedPartitionMessagesAreRefusedAfterDecoding(t *testing.T) {
	obs := observability.Default(t)
	rootPeer, shardPeer := createPeer(t), createPeer(t)
	rootNet, err := NewLibP2PRootChainNetwork(rootPeer, 100, 5*time.Second, obs)
	require.NoError(t, err)
	t.Cleanup(rootNet.Close)
	shardNet, err := NewShardNetwork(shardPeer, obs, ShardNetworkOptions{ReceivedChannelCapacity: 100, BlockCertificationTimeout: 5 * time.Second, HandshakeTimeout: 5 * time.Second})
	require.NoError(t, err)
	t.Cleanup(shardNet.Close)
	shardPeer.Network().Peerstore().AddAddrs(rootPeer.ID(), rootPeer.MultiAddresses(), peerstore.PermanentAddrTTL)
	rootPeer.Network().Peerstore().AddAddrs(shardPeer.ID(), shardPeer.MultiAddresses(), peerstore.PermanentAddrTTL)

	t.Run("to a root", func(t *testing.T) {
		requireOnlyCompleteDelivered(t, messagecases.RootPartition(), shardNet.LibP2PNetwork, rootPeer.ID(), rootNet.ReceivedChannel())
		for _, b := range rootNet.ingress {
			require.Eventually(t, func() bool { return b.Used() == 0 }, 5*time.Second, 10*time.Millisecond, "nothing stays reserved for a refused message")
		}
	})
	t.Run("to a shard node", func(t *testing.T) {
		requireOnlyCompleteDelivered(t, messagecases.Shard(), rootNet, shardPeer.ID(), shardNet.ReceivedChannel())
	})
}

// Every message type of the root consensus network, and every one a root and a shard node receive from each other, checks its own
// structure: a new type cannot be registered without a check.
func TestReceivedMessageTypesCheckTheirStructure(t *testing.T) {
	obs := observability.Default(t)
	consensus, err := NewLibP2RootConsensusNetwork(createPeer(t), 8, time.Second, obs)
	require.NoError(t, err)
	root, err := NewLibP2PRootChainNetwork(createPeer(t), 8, time.Second, obs)
	require.NoError(t, err)
	shard, err := NewShardNetwork(createPeer(t), obs, DefaultShardNetworkOptions)
	require.NoError(t, err)
	// the networks send to each other what the other one receives: the registered send types are the received ones
	for name, n := range map[string]*LibP2PNetwork{"root consensus": consensus, "root partition": root, "shard": shard.LibP2PNetwork} {
		require.NotEmpty(t, n.sendProtocols, name)
		for typ := range n.sendProtocols {
			if typ.Kind() != reflect.Pointer {
				continue
			}
			_, ok := reflect.New(typ.Elem()).Interface().(StructureChecker)
			require.True(t, ok, "%s network: %s has no CheckStructure", name, typ)
		}
	}
}
