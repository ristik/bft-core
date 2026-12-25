package network

import (
	"context"
	"encoding/binary"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/peerstore"
	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/network/protocol/handshake"
	"github.com/unicitynetwork/bft-core/internal/testutils/observability"
	"github.com/unicitynetwork/bft-go-base/types"
)

type rootIntakeFixture struct {
	root       *LibP2PNetwork
	self       *Peer
	validators map[peer.ID]bool
}

func newRootIntakeFixture(t *testing.T) *rootIntakeFixture {
	f := &rootIntakeFixture{self: createPeer(t), validators: map[peer.ID]bool{}}
	var err error
	f.root, err = NewLibP2PRootChainNetwork(f.self, 10, time.Second, observability.Default(t))
	require.NoError(t, err)
	t.Cleanup(f.root.Close)
	return f
}

// host connects another host to the root. send reports whether the root queued the message.
func (f *rootIntakeFixture) host(t *testing.T) (p *Peer, send func(msg any) bool) {
	p = createPeer(t)
	nw, err := NewShardNetwork(p, observability.Default(t), ShardNetworkOptions{ReceivedChannelCapacity: 10, BlockCertificationTimeout: 10 * time.Second, HandshakeTimeout: 10 * time.Second})
	require.NoError(t, err)
	p.Network().Peerstore().AddAddrs(f.self.ID(), f.self.MultiAddresses(), peerstore.PermanentAddrTTL)
	require.Eventually(t, func() bool {
		_, err := p.Network().DialPeer(context.Background(), f.self.ID())
		return err == nil
	}, 20*time.Second, 50*time.Millisecond)
	return p, func(msg any) bool {
		before := len(f.root.receivedMsgs)
		require.NoError(t, nw.Send(context.Background(), msg, f.self.ID()))
		deadline := time.Now().Add(400 * time.Millisecond)
		for time.Now().Before(deadline) {
			if len(f.root.receivedMsgs) > before {
				return true
			}
			time.Sleep(time.Millisecond)
		}
		return false
	}
}

func handshakeFrom(p *Peer) *handshake.Handshake {
	return &handshake.Handshake{PartitionID: 1, ShardID: types.ShardID{}, NodeID: p.ID().String()}
}

func requestMessage() *certification.BlockCertificationRequest {
	return &certification.BlockCertificationRequest{PartitionID: 1, NodeID: "node", InputRecord: &types.InputRecord{Version: 1, RoundNumber: 1}, Signature: []byte{1}}
}

// Whatever other hosts have waiting, a validator's handshakes and requests are received, up to its own places.
func TestRootKeepsPlacesForValidators(t *testing.T) {
	f := newRootIntakeFixture(t)
	validator, fromValidator := f.host(t)
	f.validators[validator.ID()] = true
	f.root.SetShardValidators(func(id peer.ID) bool { return f.validators[id] })
	stranger, fromStranger := f.host(t)
	next, fromNext := f.host(t)

	count := func(send func(any) bool, msg any) (n int) {
		for send(msg) {
			n++
		}
		return n
	}
	require.Equal(t, handshakesOthers/2, count(fromStranger, handshakeFrom(stranger)))
	require.Equal(t, requestBytesOthers/2/requestMinChargeOthers, count(fromStranger, requestMessage()))
	require.True(t, fromNext(handshakeFrom(next)), "another host still has places")
	require.True(t, fromNext(requestMessage()))

	require.Equal(t, handshakesPerValidator, count(fromValidator, handshakeFrom(validator)))
	for range requestBytesPerValidator / requestMinCharge {
		require.True(t, fromValidator(requestMessage()))
	}

	// everything is given back as the node takes the messages, each with its sender
	received := f.root.ReceivedChannel()
	require.Eventually(t, func() bool {
		select {
		case msg := <-received:
			from, _, ok := f.root.TakeOrigin(msg)
			require.True(t, ok)
			if h, isHandshake := msg.(*handshake.Handshake); isHandshake {
				require.Equal(t, h.NodeID, from.String())
			}
		default:
		}
		for _, b := range f.root.ingress {
			if b.Used() != 0 {
				return false
			}
		}
		return true
	}, 20*time.Second, time.Microsecond)
	require.Empty(t, f.root.origins)
}

// A frame that is announced and never sent takes no more than its first step, and none of a validator's bytes.
func TestAnnouncedRequestsKeepNoValidatorOut(t *testing.T) {
	f := newRootIntakeFixture(t)
	validator, fromValidator := f.host(t)
	f.root.SetShardValidators(func(id peer.ID) bool { return id == validator.ID() })
	f.root.streamReadTimeout = 20 * time.Second
	for range 5 {
		p, _ := f.host(t)
		for range 3 {
			s, err := p.CreateStream(t.Context(), f.self.ID(), ProtocolBlockCertification)
			require.NoError(t, err)
			t.Cleanup(func() { _ = s.Reset() })
			_, err = s.Write(binary.AppendUvarint(nil, certification.MaxBlockCertificationRequestFrame))
			require.NoError(t, err)
		}
	}
	time.Sleep(200 * time.Millisecond)
	require.True(t, fromValidator(requestMessage()))
	large := requestMessage()
	large.ZkProof = make([]byte, requestBytesPerValidator+1<<20) // beyond its own bytes: from the validators' common part
	require.True(t, fromValidator(large))
}

// Before the root knows its shards' validators, and for one it does not know yet, the common places serve.
func TestRootHearsAnUnknownValidator(t *testing.T) {
	f := newRootIntakeFixture(t)
	p, send := f.host(t)
	require.True(t, send(handshakeFrom(p)))
	require.True(t, send(requestMessage()))
	f.root.SetShardValidators(func(peer.ID) bool { return false })
	require.True(t, send(handshakeFrom(p)))
}

// The queue holds what a thousand validators and all other hosts may have waiting.
func TestRootReceiveQueueIsNotTheLimit(t *testing.T) {
	perValidator := requestBytesPerValidator/requestMinCharge + handshakesPerValidator
	others := requestBytesShared/requestMinCharge + requestBytesOthers/requestMinChargeOthers + handshakesOthers
	require.Greater(t, rootReceiveQueue, 1000*perValidator+others)
	require.GreaterOrEqual(t, cap(newRootIntakeFixture(t).root.receivedMsgs), rootReceiveQueue)
}
