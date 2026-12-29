package rootchain

import (
	"bytes"
	"context"
	"crypto"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	p2peer "github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/core/network"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/network/protocol/handshake"
	"github.com/unicitynetwork/bft-core/core/quorumweight"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/zkverifier"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/zkverifier/rsmt"
	test "github.com/unicitynetwork/bft-core/internal/testutils"
	testobservability "github.com/unicitynetwork/bft-core/internal/testutils/observability"
	"github.com/unicitynetwork/bft-core/internal/testutils/peer"
	testsig "github.com/unicitynetwork/bft-core/internal/testutils/sig"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
	"github.com/unicitynetwork/bft-go-base/types"
)

type handoffBoundaryConsensus struct{ mockConsensusManager }

func (handoffBoundaryConsensus) HandoffProfileEnabled() bool { return true }

func TestProfile2NodeRefusesControlPartition(t *testing.T) {
	cm := handoffBoundaryConsensus{mockConsensusManager{shardInfo: func(types.PartitionID, types.ShardID) (*storage.ShardInfo, error) {
		return nil, errors.New("reserved partition reached shard lookup")
	}}}
	node, err := New(&network.Peer{}, mockPartitionNet{}, cm, testobservability.NOPObservability())
	require.NoError(t, err)
	require.ErrorIs(t, handshakeOfItself(node, t.Context(), &handshake.Handshake{PartitionID: rctypes.ControlPartition}), rctypes.ErrControlPartition)
	require.ErrorIs(t, requestOfItself(node, t.Context(), &certification.BlockCertificationRequest{PartitionID: rctypes.ControlPartition}), rctypes.ErrControlPartition)
}

func Test_rootNode(t *testing.T) {
	nopObs := testobservability.NOPObservability()

	t.Run("constructor", func(t *testing.T) {
		nwPeer := network.Peer{}
		cm := mockConsensusManager{}
		partNet := mockPartitionNet{}

		node, err := New(nil, partNet, cm, nopObs)
		require.Nil(t, node)
		require.EqualError(t, err, `partition listener is nil`)

		node, err = New(&nwPeer, nil, cm, nopObs)
		require.Nil(t, node)
		require.EqualError(t, err, `network is nil`)

		node, err = New(&nwPeer, partNet, cm, nopObs)
		require.NoError(t, err)
		require.NotNil(t, node)
		require.Equal(t, &nwPeer, node.GetPeer())
	})

	t.Run("Run, context cancel", func(t *testing.T) {
		nwPeer := peer.CreatePeer(t, peer.CreatePeerConfiguration(t))
		cm := mockConsensusManager{
			run: func(ctx context.Context) error {
				<-ctx.Done()
				return ctx.Err()
			},
		}

		partMsg := make(chan any)
		partNet := mockPartitionNet{recCh: func() <-chan any { return partMsg }}

		node, err := New(nwPeer, partNet, cm, nopObs)
		require.NoError(t, err)
		require.NotNil(t, node)
		require.Equal(t, nwPeer, node.GetPeer())

		done := make(chan struct{})
		ctx, cancel := context.WithCancel(t.Context())
		go func() {
			defer close(done)
			require.ErrorIs(t, node.Run(ctx), context.Canceled)
		}()

		// wait until partition network message is accepted
		partMsg <- "it's running"
		// cancel the ctx, Run should exit
		cancel()

		select {
		case <-done:
		case <-time.After(1000 * time.Millisecond):
			t.Error("not done within timeout")
		}
	})

	t.Run("Run, CM exits with error", func(t *testing.T) {
		nwPeer := peer.CreatePeer(t, peer.CreatePeerConfiguration(t))
		cmResult := make(chan error)
		cm := mockConsensusManager{
			run: func(ctx context.Context) error {
				select {
				case <-ctx.Done():
					return ctx.Err()
				case err := <-cmResult:
					return err
				}
			},
		}

		partNet, _ := newMockPartitionNet()

		node, err := New(nwPeer, partNet, cm, nopObs)
		require.NoError(t, err)
		require.NotNil(t, node)
		require.Equal(t, nwPeer, node.GetPeer())

		expErr := fmt.Errorf("something wrong in CM")
		done := make(chan struct{})
		go func() {
			defer close(done)
			require.ErrorIs(t, node.Run(t.Context()), expErr)
		}()

		// trigger error in the Consensus Manager's Run
		cmResult <- expErr

		select {
		case <-done:
		case <-time.After(1000 * time.Millisecond):
			t.Error("not done within timeout")
		}
	})
}

func Test_sendResponse(t *testing.T) {
	// node constructor requires non nil arguments but the tests
	// actually do not depend on peer and ConsensusManager.
	// The sendResponse method only depends on partitionNet.Send
	nwPeer := network.Peer{}
	cm := mockConsensusManager{}
	nopObs := testobservability.NOPObservability()

	nodeID := generateNodeID(t).String()
	certResp := validCertificationResponse(t)

	t.Run("invalid peer ID", func(t *testing.T) {
		node, err := New(&nwPeer, mockPartitionNet{}, cm, nopObs)
		require.NoError(t, err)

		err = node.sendResponse(t.Context(), "", &certResp)
		require.EqualError(t, err, `invalid receiver id: failed to parse peer ID: invalid cid: cid too short`)

		err = node.sendResponse(t.Context(), "not valid node ID", &certResp)
		require.EqualError(t, err, `invalid receiver id: failed to parse peer ID: invalid cid: selected encoding not supported`)
	})

	t.Run("invalid CertificationResponse", func(t *testing.T) {
		// CertResp is coming from ConsensusManager so this should be impossible?
		// just send it out and shard nodes should be able to ignore invalid CRsp?
		node, err := New(&nwPeer, mockPartitionNet{}, cm, nopObs)
		require.NoError(t, err)

		cr := certResp
		cr.Partition = 0
		err = node.sendResponse(t.Context(), nodeID, &cr)
		require.EqualError(t, err, `invalid certification response: partition ID is unassigned`)
	})

	t.Run("send fails", func(t *testing.T) {
		expErr := fmt.Errorf("not sending")
		partNet := mockPartitionNet{
			send: func(ctx context.Context, msg any, receivers ...p2peer.ID) error {
				return expErr
			},
		}
		node, err := New(&nwPeer, partNet, cm, nopObs)
		require.NoError(t, err)
		err = node.sendResponse(t.Context(), nodeID, &certResp)
		require.ErrorIs(t, err, expErr)
	})

	t.Run("success", func(t *testing.T) {
		partNet := mockPartitionNet{
			send: func(ctx context.Context, msg any, receivers ...p2peer.ID) error {
				require.Equal(t, &certResp, msg)
				require.Len(t, receivers, 1)
				require.Equal(t, nodeID, receivers[0].String())
				return nil
			},
		}
		node, err := New(&nwPeer, partNet, cm, nopObs)
		require.NoError(t, err)
		require.NoError(t, node.sendResponse(t.Context(), nodeID, &certResp))
	})
}

func Test_onHandshake(t *testing.T) {
	// node constructor requires non nil peer but the tests
	// actually do not depend on valid peer
	// depends on consensusManager.ShardInfo and partitionNet.Send
	nwPeer := network.Peer{}
	nodeID := generateNodeID(t)
	certResp := validCertificationResponse(t)
	nopObs := testobservability.NOPObservability()
	signer, err := abcrypto.NewInMemorySecp256K1Signer()
	require.NoError(t, err)
	verifier, err := signer.Verifier()
	require.NoError(t, err)
	publicKey, err := verifier.MarshalPublicKey()
	require.NoError(t, err)

	t.Run("invalid handshake msg", func(t *testing.T) {
		partNet := mockPartitionNet{}
		cm := mockConsensusManager{}
		node, err := New(&nwPeer, partNet, cm, nopObs)
		require.NoError(t, err)
		msg := handshake.Handshake{
			PartitionID: 0, // invalid partition ID
			ShardID:     certResp.Shard,
			NodeID:      nodeID.String(),
		}
		err = handshakeOfItself(node, t.Context(), &msg)
		require.EqualError(t, err, `invalid handshake request: invalid partition identifier`)
	})

	t.Run("no ShardInfo", func(t *testing.T) {
		partNet := mockPartitionNet{}
		msg := handshake.Handshake{
			PartitionID: certResp.Partition + 1,
			ShardID:     certResp.Shard,
			NodeID:      nodeID.String(),
		}
		expErr := fmt.Errorf("nope, no such shard")
		cm := mockConsensusManager{
			shardInfo: func(partition types.PartitionID, shard types.ShardID) (*storage.ShardInfo, error) {
				require.EqualValues(t, msg.PartitionID, partition)
				require.EqualValues(t, msg.ShardID, shard)
				return nil, expErr
			},
		}
		node, err := New(&nwPeer, partNet, cm, nopObs)
		require.NoError(t, err)
		err = handshakeOfItself(node, t.Context(), &msg)
		require.EqualError(t, err, fmt.Errorf(`reading partition %s certificate: %w`, msg.PartitionID, expErr).Error())
	})

	t.Run("failure to send response", func(t *testing.T) {
		partNet := mockPartitionNet{
			send: func(ctx context.Context, msg any, receivers ...p2peer.ID) error {
				return fmt.Errorf("not sending")
			},
		}
		cm := mockConsensusManager{
			shardInfo: func(partition types.PartitionID, shard types.ShardID) (*storage.ShardInfo, error) {
				return newMockShardInfo(t, nodeID.String(), publicKey, certResp), nil
			},
		}
		node, err := New(&nwPeer, partNet, cm, nopObs)
		require.NoError(t, err)

		msg := handshake.Handshake{
			PartitionID: certResp.Partition,
			ShardID:     certResp.Shard,
			NodeID:      nodeID.String(),
		}
		err = handshakeOfItself(node, t.Context(), &msg)
		require.EqualError(t, err, `failed to send response: not sending`)
	})

	t.Run("success", func(t *testing.T) {
		partNet := mockPartitionNet{
			send: func(ctx context.Context, msg any, receivers ...p2peer.ID) error {
				require.Equal(t, &certResp, msg)
				require.Len(t, receivers, 1)
				require.Equal(t, nodeID, receivers[0])
				return nil
			},
		}
		cm := mockConsensusManager{
			shardInfo: func(partition types.PartitionID, shard types.ShardID) (*storage.ShardInfo, error) {
				return newMockShardInfo(t, nodeID.String(), publicKey, certResp), nil
			},
		}
		node, err := New(&nwPeer, partNet, cm, nopObs)
		require.NoError(t, err)

		msg := handshake.Handshake{
			PartitionID: certResp.Partition,
			ShardID:     certResp.Shard,
			NodeID:      nodeID.String(),
		}
		require.NoError(t, handshakeOfItself(node, t.Context(), &msg))
	})

	// A retired or superseded validator key is refused at the handshake by the installed set's membership check:
	// it gets no response and no subscription, and the refusal is the typed membership error.
	t.Run("a node outside the active set is refused and not subscribed", func(t *testing.T) {
		retired := generateNodeID(t)
		sends := 0
		partNet := mockPartitionNet{
			send: func(ctx context.Context, msg any, receivers ...p2peer.ID) error {
				sends++
				return nil
			},
		}
		cm := mockConsensusManager{
			shardInfo: func(partition types.PartitionID, shard types.ShardID) (*storage.ShardInfo, error) {
				return newMockShardInfo(t, nodeID.String(), publicKey, certResp), nil // the active set is {nodeID}
			},
		}
		node, err := New(&nwPeer, partNet, cm, nopObs)
		require.NoError(t, err)
		msg := handshake.Handshake{PartitionID: certResp.Partition, ShardID: certResp.Shard, NodeID: retired.String()}
		err = handshakeOfItself(node, t.Context(), &msg)
		require.ErrorIs(t, err, storage.ErrNodeNotInTrustBase)
		require.ErrorContains(t, err, "node ID is not in active validator set")
		require.Zero(t, sends, "a refused node receives no certificate")
		subscribed := func() map[p2peer.ID]int {
			node.subscription.mu.RLock()
			defer node.subscription.mu.RUnlock()
			return maps.Clone(node.subscription.subs[partitionShard{certResp.Partition, certResp.Shard.Key()}])
		}
		require.NotContains(t, subscribed(), retired, "a refused node is not subscribed")

		// Control: the active member of the same set is accepted by the same code path.
		msg.NodeID = nodeID.String()
		require.NoError(t, handshakeOfItself(node, t.Context(), &msg))
		require.Equal(t, 1, sends)
		require.Contains(t, subscribed(), nodeID)
	})

	// Regression: a partition that has already produced certified blocks must
	// still be (re)subscribed on handshake. The subscription has a bounded
	// per-peer response quota (see responsesPerSubscription) which repeat UCs
	// on T2 timeout drain without refilling; handshake is the only refresh
	// mechanism for an idle partition. If onHandshake skips Subscribe once
	// LastCR.UC.GetRoundNumber() > 0, the partition silently falls off the
	// subscriber map and BFT Core logs "0 receivers" on subsequent repeat UCs.
	t.Run("post-genesis handshake re-subscribes", func(t *testing.T) {
		cr := validCertificationResponse(t)
		cr.UC.InputRecord.RoundNumber = 42 // post-genesis: GetRoundNumber() > 0

		partNet := mockPartitionNet{
			send: func(ctx context.Context, msg any, receivers ...p2peer.ID) error {
				return nil
			},
		}
		cm := mockConsensusManager{
			shardInfo: func(partition types.PartitionID, shard types.ShardID) (*storage.ShardInfo, error) {
				return newMockShardInfo(t, nodeID.String(), publicKey, cr), nil
			},
		}
		node, err := New(&nwPeer, partNet, cm, nopObs)
		require.NoError(t, err)

		msg := handshake.Handshake{
			PartitionID: cr.Partition,
			ShardID:     cr.Shard,
			NodeID:      nodeID.String(),
		}
		require.NoError(t, handshakeOfItself(node, t.Context(), &msg))

		// Subscribe must have been called — the peer should be registered with
		// a full response quota, not absent from the subs map.
		key := partitionShard{cr.Partition, cr.Shard.Key()}
		node.subscription.mu.RLock()
		defer node.subscription.mu.RUnlock()
		peers, ok := node.subscription.subs[key]
		require.True(t, ok, "partition must be present in subs map after post-genesis handshake")
		require.Equal(t, responsesPerSubscription, peers[nodeID],
			"peer quota must be refilled by handshake")
	})
}

/*
Test_SubscriptionRenewalDependsOnSubmitting is the integration reproduction for #92's traced restart
refusals, at the layer that produces them: the root chain's own handshake and subscription handling,
driven through Node.onHandshake and the real Subscriptions.

The sequence is the one a restarted shard node actually goes through. It handshakes, which sends it
the current certificate and grants a subscription; the subscription then carries
responsesPerSubscription further certificates; and after that it receives nothing, because the only
two things that refill the quota are a handshake and a block certification request — and a node that
is non-voting under #105 sends neither. Delivery resumes only when its own inactivity timer provokes
a fresh handshake, which by default is 30 seconds later.

The certificates lost in that window are what invalidate the node's continuity state and leave it
refusing with no-anchor or continuity-gap, which is the shard-side symptom traced in #109.
*/
func Test_SubscriptionRenewalDependsOnSubmitting(t *testing.T) {
	nwPeer := network.Peer{}
	nodeID := generateNodeID(t)
	certResp := validCertificationResponse(t)
	signer, err := abcrypto.NewInMemorySecp256K1Signer()
	require.NoError(t, err)
	verifier, err := signer.Verifier()
	require.NoError(t, err)
	publicKey, err := verifier.MarshalPublicKey()
	require.NoError(t, err)

	var delivered atomic.Int64
	partNet := mockPartitionNet{
		send: func(ctx context.Context, msg any, receivers ...p2peer.ID) error {
			delivered.Add(int64(len(receivers)))
			return nil
		},
	}
	cm := mockConsensusManager{
		shardInfo: func(partition types.PartitionID, shard types.ShardID) (*storage.ShardInfo, error) {
			return newMockShardInfo(t, nodeID.String(), publicKey, certResp), nil
		},
	}
	node, err := New(&nwPeer, partNet, cm, testobservability.NOPObservability())
	require.NoError(t, err)

	hs := handshake.Handshake{PartitionID: certResp.Partition, ShardID: certResp.Shard, NodeID: nodeID.String()}

	// 1. The handshake: the node is authorized, subscribed, and sent the current certificate.
	require.NoError(t, handshakeOfItself(node, t.Context(), &hs))
	node.subscription.Wait()
	require.EqualValues(t, 1, delivered.Load(), "the handshake itself answers with the last certificate")

	// 2. The subscription then carries exactly responsesPerSubscription certificates.
	for i := 0; i < responsesPerSubscription; i++ {
		node.subscription.Send(t.Context(), &certResp)
	}
	node.subscription.Wait()
	require.EqualValues(t, 1+responsesPerSubscription, delivered.Load())

	// 3. Exhaustion. The shard submits nothing — this node is non-voting — so nothing refills the
	//    quota, and further certificates are simply not delivered to it. It is still a subscriber;
	//    it just receives no evidence.
	before := delivered.Load()
	for i := 0; i < 5; i++ {
		node.subscription.Send(t.Context(), &certResp)
	}
	node.subscription.Wait()
	require.Equal(t, before, delivered.Load(),
		"five certified rounds pass and the node is told about none of them")

	// 4. Delayed renewal. In production this is BFTClient's inactivity timer, 30s by default.
	require.NoError(t, handshakeOfItself(node, t.Context(), &hs))
	node.subscription.Wait()
	require.Equal(t, before+1, delivered.Load(), "the handshake answers again")
	node.subscription.Send(t.Context(), &certResp)
	node.subscription.Wait()
	require.Equal(t, before+2, delivered.Load(), "and delivery resumes — for another two certificates")
}

func Test_handlePartitionMsg(t *testing.T) {
	nopObs := testobservability.NOPObservability()
	nwPeer := network.Peer{}
	nodeID := generateNodeID(t)
	certResp := validCertificationResponse(t)
	signer, err := abcrypto.NewInMemorySecp256K1Signer()
	require.NoError(t, err)
	verifier, err := signer.Verifier()
	require.NoError(t, err)
	publicKey, err := verifier.MarshalPublicKey()
	require.NoError(t, err)

	t.Run("unsupported message", func(t *testing.T) {
		partNet := mockPartitionNet{}
		cm := mockConsensusManager{}
		node, err := New(&nwPeer, partNet, cm, nopObs)
		require.NoError(t, err)
		err = node.handlePartitionMsg(t.Context(), "", 555)
		require.EqualError(t, err, `unknown message type int`)
	})

	t.Run("handshake", func(t *testing.T) {
		sendCalled := 0
		partNet := mockPartitionNet{
			send: func(ctx context.Context, msg any, receivers ...p2peer.ID) error {
				require.Equal(t, &certResp, msg)
				require.Len(t, receivers, 1)
				require.Equal(t, nodeID, receivers[0])
				sendCalled++
				return nil
			},
		}
		cm := mockConsensusManager{
			shardInfo: func(partition types.PartitionID, shard types.ShardID) (*storage.ShardInfo, error) {
				return newMockShardInfo(t, nodeID.String(), publicKey, certResp), nil
			},
		}
		node, err := New(&nwPeer, partNet, cm, nopObs)
		require.NoError(t, err)

		msg := handshake.Handshake{
			PartitionID: certResp.Partition,
			ShardID:     certResp.Shard,
			NodeID:      nodeID.String(),
		}
		require.NoError(t, node.handlePartitionMsg(t.Context(), nodeID, &msg))
		require.EqualValues(t, 1, sendCalled)
	})

	t.Run("Certification Request", func(t *testing.T) {
		// calls onBlockCertificationRequest with the message and one of
		// the first things there ShardInfo is requested from CM.
		// Return known error so we know expected calls did happen...
		partNet := mockPartitionNet{}
		expErr := errors.New("nope")
		cm := mockConsensusManager{
			shardInfo: func(partition types.PartitionID, shard types.ShardID) (*storage.ShardInfo, error) {
				return nil, expErr
			},
		}
		node, err := New(&nwPeer, partNet, cm, nopObs)
		require.NoError(t, err)

		msg := certification.BlockCertificationRequest{
			PartitionID: certResp.Partition,
			ShardID:     certResp.Shard,
			NodeID:      nodeID.String(),
		}
		require.ErrorIs(t, node.handlePartitionMsg(t.Context(), "", &msg), expErr)
	})
}

func Test_partitionMsgLoop(t *testing.T) {
	nwPeer := network.Peer{}

	t.Run("cancel ctx", func(t *testing.T) {
		partNet, _ := newMockPartitionNet()
		cm := mockConsensusManager{}

		done := make(chan struct{})
		node, err := New(&nwPeer, partNet, cm, testobservability.Default(t))
		require.NoError(t, err)

		ctx, cancel := context.WithCancel(t.Context())
		go func() {
			defer close(done)
			require.ErrorIs(t, node.partitionMsgLoop(ctx), context.Canceled)
		}()

		time.AfterFunc(100*time.Millisecond, cancel)
		select {
		case <-done:
		case <-time.After(1000 * time.Millisecond):
			t.Error("msg loop didn't quit within timeout")
		}
	})

	t.Run("msg chan closed", func(t *testing.T) {
		partNet, partMsg := newMockPartitionNet()
		cm := mockConsensusManager{}

		done := make(chan struct{})
		node, err := New(&nwPeer, partNet, cm, testobservability.Default(t))
		require.NoError(t, err)

		go func() {
			defer close(done)
			require.EqualError(t, node.partitionMsgLoop(t.Context()), `partition channel closed`)
		}()

		close(partMsg)
		select {
		case <-done:
		case <-time.After(1000 * time.Millisecond):
			t.Error("msg loop didn't quit within timeout")
		}
	})

	t.Run("unsupported message", func(t *testing.T) {
		// could check that warning was logged but we just make sure it doesn't crash...
		partMsg := make(chan any)
		partNet := mockPartitionNet{
			recCh: func() <-chan any { return partMsg },
		}
		cm := mockConsensusManager{}

		done := make(chan struct{})
		node, err := New(&nwPeer, partNet, cm, testobservability.Default(t))
		require.NoError(t, err)

		ctx, cancel := context.WithCancel(t.Context())
		go func() {
			defer close(done)
			require.ErrorIs(t, node.partitionMsgLoop(ctx), context.Canceled)
		}()

		partMsg <- "not a valid message"

		cancel()
		select {
		case <-done:
		case <-time.After(1000 * time.Millisecond):
			t.Error("msg loop didn't quit within timeout")
		}
	})
}

func TestInvalidRSMTRootClaimsDoNotBlockAnotherShard(t *testing.T) {
	var oldKey, newKey [32]byte
	oldKey[0], newKey[0] = 0x00, 0x80
	oldValue, newValue := []byte("old"), []byte("new")
	oldLeaf := rsmt.HashLeaf(oldKey, oldValue)
	// the tree stores the new leaf's value derived from the declared one and the round's reference time (the requests' timestamp)
	stamp := types.NewTimestamp()
	newStored := rsmt.LeafValue(newValue, stamp)
	newLeaf := rsmt.HashLeaf(newKey, newStored[:])
	newRoot := rsmt.HashNode(oldLeaf, newLeaf, 0, rsmt.PrefixRegion(oldKey, 0))
	proofStream := append([]byte{0x04}, oldKey[:]...) // O_L(old key, old value)
	proofStream = append(proofStream, 0, byte(len(oldValue)))
	proofStream = append(proofStream, oldValue...)
	proofStream = append(proofStream, 0x01, 0x02, 0) // L(new leaf), N(0)
	proof, err := rsmt.EncodeEnvelope([]rsmt.Leaf{{Key: newKey, Value: newValue}}, proofStream)
	require.NoError(t, err)
	oldRoot := append([]byte(nil), oldLeaf[:]...)
	claimedNewRoot := append([]byte(nil), newRoot[:]...)

	shardID := func(t *testing.T, text string) types.ShardID {
		t.Helper()
		var id types.ShardID
		require.NoError(t, id.UnmarshalText([]byte(text)))
		return id
	}

	for _, tc := range []struct {
		name       string
		mutatePrev bool
	}{
		{name: "claimed prior root", mutatePrev: true},
		{name: "claimed new root"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			badShard, healthyShard := shardID(t, "0x40"), shardID(t, "0xc0")
			nodeID, nodeID2 := generateNodeID(t).String(), generateNodeID(t).String()
			signer, verifier := testsig.CreateSignerAndVerifier(t)
			sigKey, err := verifier.MarshalPublicKey()
			require.NoError(t, err)
			signer2, verifier2 := testsig.CreateSignerAndVerifier(t)
			sigKey2, err := verifier2.MarshalPublicKey()
			require.NoError(t, err)
			validators := []*types.NodeInfo{{NodeID: nodeID, SigKey: sigKey, Stake: 1}, {NodeID: nodeID2, SigKey: sigKey2, Stake: 1}}

			makeShardInfo := func(id types.ShardID, root []byte) *storage.ShardInfo {
				t.Helper()
				const partition = types.PartitionID(9)
				lastInput := &types.InputRecord{
					Version: 1, PreviousHash: test.RandomBytes(32), Hash: append([]byte(nil), root...),
					BlockHash: test.RandomBytes(32), SummaryValue: []byte{1}, RoundNumber: 3864,
					Epoch: 2, Timestamp: stamp,
				}
				last := certification.CertificationResponse{
					Partition: partition, Shard: id,
					UC: types.UnicityCertificate{
						InputRecord:            lastInput,
						UnicityTreeCertificate: &types.UnicityTreeCertificate{Version: 1, Partition: partition},
						UnicitySeal:            &types.UnicitySeal{Timestamp: stamp},
					},
				}
				require.NoError(t, last.SetTechnicalRecord(certification.TechnicalRecord{
					Round: 3864, Epoch: 2, Leader: nodeID, StatHash: []byte("state hash"), FeeHash: []byte("fee hash"),
				}))
				require.NoError(t, last.IsValid())
				conf := &types.PartitionDescriptionRecord{
					Version: 1, NetworkID: 5, PartitionID: partition, ShardID: id, Epoch: 2,
					T2Timeout:       2 * time.Second,
					PartitionParams: map[string]string{"proof_type": "aggregator_rsmt_v1"},
					Validators:      validators,
				}
				si, err := storage.NewShardInfo(conf, crypto.SHA256)
				require.NoError(t, err)
				si.LastCR = &last
				si.TR, si.Reference = last.Technical, rctypes.ShardReference{Round: 1, Time: stamp, Epoch: 1}
				require.NoError(t, si.IsValid())
				si.RootHash = append([]byte(nil), root...)
				require.Equal(t, root, si.RootHash)
				return si
			}

			badPrior := append([]byte(nil), oldRoot...)
			badNew := append([]byte(nil), claimedNewRoot...)
			if tc.mutatePrev {
				badPrior[0] ^= 0x01
			} else {
				badNew[0] ^= 0x01
			}
			badCurrentRoot := oldRoot
			badClaimedNew := claimedNewRoot
			if tc.mutatePrev {
				badCurrentRoot = badPrior
			} else {
				badClaimedNew = badNew
			}
			badInfo := makeShardInfo(badShard, badCurrentRoot)
			healthyInfo := makeShardInfo(healthyShard, oldRoot)
			makeRequest := func(id types.ShardID, node string, si *storage.ShardInfo, nextRoot []byte) certification.BlockCertificationRequest {
				t.Helper()
				ir := si.LastCR.UC.InputRecord.NewRepeatIR()
				ir.PreviousHash = append([]byte(nil), si.RootHash...)
				ir.Hash = append([]byte(nil), nextRoot...)
				ir.BlockHash = test.RandomBytes(32)
				req := certification.BlockCertificationRequest{
					PartitionID: si.PartitionID, ShardID: id, NodeID: node,
					InputRecord: ir, BlockSize: 1, StateSize: 2, ZkProof: append([]byte(nil), proof...),
				}
				require.NoError(t, req.Sign(signer))
				require.NoError(t, si.ValidRequest(&req))
				return req
			}
			invalid := makeRequest(badShard, nodeID, badInfo, badClaimedNew)
			var statuses []uint32
			partNet := mockPartitionNet{send: func(_ context.Context, msg any, _ ...p2peer.ID) error {
				resp, ok := msg.(*certification.CertificationResponse)
				require.True(t, ok, "expected a certification response, got %T", msg)
				statuses = append(statuses, resp.Status)
				return nil
			}}
			var certified []consensus.IRChangeRequest
			cm := mockConsensusManager{
				shardInfo: func(partition types.PartitionID, id types.ShardID) (*storage.ShardInfo, error) {
					require.Equal(t, types.PartitionID(9), partition)
					switch id.Key() {
					case badShard.Key():
						return badInfo, nil
					case healthyShard.Key():
						return healthyInfo, nil
					default:
						return nil, fmt.Errorf("unexpected shard %s", id)
					}
				},
				requestCert: func(_ context.Context, req consensus.IRChangeRequest) error {
					certified = append(certified, req)
					return nil
				},
			}
			node, err := New(&network.Peer{}, partNet, cm, testobservability.NOPObservability())
			require.NoError(t, err)

			err = requestOfItself(node, t.Context(), &invalid)
			require.ErrorIs(t, err, zkverifier.ErrProofVerificationFailed)
			require.Equal(t, []uint32{certification.CertStatusProofInvalid}, statuses)
			require.Empty(t, certified, "a false root claim must not enter root consensus")

			first := makeRequest(healthyShard, nodeID, healthyInfo, claimedNewRoot)
			second := first
			second.NodeID = nodeID2
			second.InputRecord = first.InputRecord.NewRepeatIR()
			second.ZkProof = append([]byte(nil), first.ZkProof...)
			require.NoError(t, second.Sign(signer2))
			require.NoError(t, requestOfItself(node, t.Context(), &first))
			require.NoError(t, requestOfItself(node, t.Context(), &second))
			require.Len(t, certified, 1, "the other shard reaches certification in the same node window")
			require.Equal(t, healthyShard, certified[0].Shard)
			require.Equal(t, types.PartitionID(9), certified[0].Partition)
			require.Len(t, certified[0].Requests, 2)
			require.Equal(t, []uint32{certification.CertStatusProofInvalid}, statuses,
				"the healthy shard is not rejected with the bad shard's proof response")
		})
	}
}

func Test_onBlockCertificationRequest(t *testing.T) {
	// network peer and partition network are not used by the test
	// but we need non nil values for the constructor
	nwPeer := network.Peer{}
	partNet := mockPartitionNet{}

	nodeID := generateNodeID(t).String()
	nodeID2 := generateNodeID(t).String()

	// create "valid looking" (ie satisfy the checks performed by the tests here) data
	shardConf := &types.PartitionDescriptionRecord{
		Version:     1,
		NetworkID:   5,
		PartitionID: 1,
		T2Timeout:   2000 * time.Millisecond,
	}
	partitionIR := types.InputRecord{
		Version:      1,
		PreviousHash: test.RandomBytes(32),
		Hash:         []byte{0, 0, 0, 1},
		BlockHash:    []byte{0, 0, 1, 2},
		SummaryValue: []byte{0, 0, 1, 3},
		RoundNumber:  3864,
		Epoch:        2,
		Timestamp:    types.NewTimestamp(),
	}

	// valid certification response
	certResp := certification.CertificationResponse{
		Partition: shardConf.PartitionID,
		Shard:     types.ShardID{},
		UC: types.UnicityCertificate{
			InputRecord: &types.InputRecord{
				Hash:      test.RandomBytes(32),
				BlockHash: test.RandomBytes(32),
			},
			UnicityTreeCertificate: &types.UnicityTreeCertificate{
				Version:   1,
				Partition: shardConf.PartitionID,
			},
			UnicitySeal: &types.UnicitySeal{
				Timestamp: types.NewTimestamp(),
			},
		},
	}
	require.NoError(t,
		certResp.SetTechnicalRecord(certification.TechnicalRecord{
			Round:    partitionIR.RoundNumber,
			Epoch:    partitionIR.Epoch,
			Leader:   nodeID,
			StatHash: []byte("state hash"),
			FeeHash:  []byte("fee hash"),
		}))
	require.NoError(t, certResp.IsValid())

	// create ShardInfo for the shard
	signer, verifier := testsig.CreateSignerAndVerifier(t)
	sigKey, err := verifier.MarshalPublicKey()
	require.NoError(t, err)
	signer2, verifier2 := testsig.CreateSignerAndVerifier(t)
	sigKey2, err := verifier2.MarshalPublicKey()
	require.NoError(t, err)
	shardConf.Validators = []*types.NodeInfo{
		{NodeID: nodeID, SigKey: sigKey, Stake: 1},
		{NodeID: nodeID2, SigKey: sigKey2, Stake: 1},
	}
	si, err := storage.NewShardInfo(shardConf, crypto.SHA256)
	require.NoError(t, err)
	si.LastCR = &certResp
	si.TR, si.Reference = certResp.Technical, rctypes.ShardReference{Round: 1, Time: certResp.UC.UnicitySeal.Timestamp, Epoch: 1}
	require.NoError(t, si.IsValid())

	// certification request which is valid for the ShardInfo
	validCertRequest := certification.BlockCertificationRequest{
		PartitionID: shardConf.PartitionID,
		ShardID:     types.ShardID{},
		NodeID:      nodeID,
		InputRecord: partitionIR.NewRepeatIR(),
		BlockSize:   10,
		StateSize:   1024,
	}
	validCertRequest.InputRecord.PreviousHash = si.RootHash
	validCertRequest.InputRecord.Hash = test.RandomBytes(32)
	require.NoError(t, validCertRequest.Sign(signer))
	require.NoError(t, si.ValidRequest(&validCertRequest))

	t.Run("invalid request - no ShardInfo", func(t *testing.T) {
		cm := mockConsensusManager{
			shardInfo: func(partition types.PartitionID, shard types.ShardID) (*storage.ShardInfo, error) {
				require.Equal(t, validCertRequest.PartitionID, partition)
				require.Equal(t, validCertRequest.ShardID, shard)
				return nil, errors.New("no SI")
			},
		}

		node, err := New(&nwPeer, partNet, cm, testobservability.Default(t))
		require.NoError(t, err)
		err = requestOfItself(node, t.Context(), &validCertRequest)
		require.EqualError(t, err, `acquiring shard 00000001 -  info: no SI`)
	})

	t.Run("invalid request - invalid NodeID", func(t *testing.T) {
		cm := mockConsensusManager{
			shardInfo: func(partition types.PartitionID, shard types.ShardID) (*storage.ShardInfo, error) {
				return newMockShardInfo(t, "not valid ID", sigKey, certResp), nil
			},
		}

		node, err := New(&nwPeer, partNet, cm, testobservability.Default(t))
		require.NoError(t, err)
		cr := validCertRequest
		cr.NodeID = "not valid ID"
		err = requestOfItself(node, t.Context(), &cr)
		require.ErrorIs(t, err, errNotFromNamedNode)
	})

	t.Run("nil request is refused at entry", func(t *testing.T) {
		cm := &mockConsensusManager{shardInfo: func(types.PartitionID, types.ShardID) (*storage.ShardInfo, error) {
			t.Fatal("a nil request reached the shard info lookup")
			return nil, nil
		}}
		node, err := New(&nwPeer, mockPartitionNet{}, cm, testobservability.Default(t))
		require.NoError(t, err)
		err = requestOfItself(node, t.Context(), nil)
		require.ErrorIs(t, err, rctypes.ErrInvalidRequest)
		require.ErrorIs(t, err, certification.ErrBlockCertificationRequestIsNil)
		require.Empty(t, node.incomingRequests.store)
	})

	t.Run("invalid request", func(t *testing.T) {
		// in case of invalid request we respond with the latest cert of the shard
		// wrapped in a rejection envelope (Status=RequestInvalid, Message=why).
		sendCallCnt := 0
		partNet := mockPartitionNet{
			send: func(ctx context.Context, msg any, receivers ...p2peer.ID) error {
				resp, ok := msg.(*certification.CertificationResponse)
				require.True(t, ok, "expected *CertificationResponse, got %T", msg)
				require.Equal(t, certification.CertStatusRequestInvalid, resp.Status)
				require.NotEmpty(t, resp.Message)
				// The wrapped UC/Technical must still be the last-good certificate.
				require.Equal(t, certResp.Partition, resp.Partition)
				require.Equal(t, certResp.Technical, resp.Technical)
				require.Equal(t, certResp.UC.TRHash, resp.UC.TRHash)
				sendCallCnt++
				return nil
			},
		}

		/*** case 1: request from unknown node ***/

		cm := &mockConsensusManager{
			shardInfo: func(partition types.PartitionID, shard types.ShardID) (*storage.ShardInfo, error) {
				// return SI which has empty TrustBase so the request is invalid (unknown node)
				// however, we still send response with current certificate!
				// should we change it so that when the node is not in the TB we just ignore the request?
				return &storage.ShardInfo{LastCR: &certResp}, nil
			},
		}
		node, err := New(&nwPeer, partNet, cm, testobservability.Default(t))
		require.NoError(t, err)

		err = requestOfItself(node, t.Context(), &validCertRequest)
		require.EqualError(t, err, `invalid block certification request: invalid certification request: node "`+nodeID+`" is not in the trustbase of the shard`)
		require.ErrorIs(t, err, storage.ErrNodeNotInTrustBase)
		require.ErrorIs(t, err, quorumweight.ErrUnknownSigner)
		require.EqualValues(t, 1, sendCallCnt)

		/*** case 2: invalid request from a node in the trustbase ***/

		// return SI where the node is in the TB
		cm.shardInfo = func(partition types.PartitionID, shard types.ShardID) (*storage.ShardInfo, error) {
			return si, nil
		}
		// invalidate CertRequest - any change invalidates the signature
		cr := validCertRequest
		cr.BlockSize++
		err = requestOfItself(node, t.Context(), &cr)
		require.EqualError(t, err, `invalid block certification request: invalid certification request: signature verification: verification failed`)
		require.ErrorIs(t, err, quorumweight.ErrInvalidSignature)
		require.EqualValues(t, 2, sendCallCnt, "expected that the latest Cert is sent to the node")
	})

	t.Run("invalid RSMT proof is rejected before certification", func(t *testing.T) {
		// Keep the request signature and shard continuity valid so rejection
		// reaches the configured proof verifier itself.
		oldParams := si.PartitionParams
		oldRoot := si.RootHash
		t.Cleanup(func() { si.PartitionParams, si.RootHash = oldParams, oldRoot })
		si.PartitionParams = map[string]string{"proof_type": "aggregator_rsmt_v1"}
		si.RootHash = test.RandomBytes(32)
		cr := validCertRequest
		cr.InputRecord = validCertRequest.InputRecord.NewRepeatIR()
		cr.InputRecord.PreviousHash = si.RootHash
		cr.ZkProof = []byte{0xff, 0x00} // malformed RSMT envelope
		require.NoError(t, cr.Sign(signer))
		var certReqCalls, responseCalls int
		partNet := mockPartitionNet{send: func(_ context.Context, msg any, _ ...p2peer.ID) error {
			resp, ok := msg.(*certification.CertificationResponse)
			require.True(t, ok, "expected certification response, got %T", msg)
			require.Equal(t, certification.CertStatusProofInvalid, resp.Status)
			require.Equal(t, certResp.UC.TRHash, resp.UC.TRHash, "reject with the last certified UC")
			responseCalls++
			return nil
		}}
		cm := mockConsensusManager{
			shardInfo: func(types.PartitionID, types.ShardID) (*storage.ShardInfo, error) { return si, nil },
			requestCert: func(context.Context, consensus.IRChangeRequest) error {
				certReqCalls++
				return nil
			},
		}
		node, err := New(&nwPeer, partNet, cm, testobservability.Default(t))
		require.NoError(t, err)
		err = requestOfItself(node, t.Context(), &cr)
		require.ErrorContains(t, err, "ZK proof verification failed")
		require.Equal(t, 1, responseCalls)
		require.Zero(t, certReqCalls, "invalid proof must never enter root consensus")
		require.Empty(t, node.incomingRequests.store, "invalid proof must not advance buffered shard state")
	})

	t.Run("Equivocating Request", func(t *testing.T) {
		cm := &mockConsensusManager{
			shardInfo: func(partition types.PartitionID, shard types.ShardID) (*storage.ShardInfo, error) {
				return si, nil
			},
		}
		node, err := New(&nwPeer, partNet, cm, testobservability.Default(t))
		require.NoError(t, err)

		err = requestOfItself(node, t.Context(), &validCertRequest)
		require.NoError(t, err)
		// second request from the same node - as two votes is needed shard should be
		// in the state "in progress" and another request from the same node must return error
		err = requestOfItself(node, t.Context(), &validCertRequest)
		require.EqualError(t, err, `storing request: request of the node in this round already stored`)
	})

	t.Run("failure to RequestCertification", func(t *testing.T) {
		expErr := errors.New("CM out of order")
		cm := &mockConsensusManager{
			shardInfo: func(partition types.PartitionID, shard types.ShardID) (*storage.ShardInfo, error) {
				return si, nil
			},
			requestCert: func(ctx context.Context, cr consensus.IRChangeRequest) error {
				return expErr
			},
		}
		key := partitionShard{validCertRequest.PartitionID, validCertRequest.ShardID.Key()}

		node, err := New(&nwPeer, partNet, cm, testobservability.Default(t))
		require.NoError(t, err)
		require.NotContains(t, node.incomingRequests.store, key)

		// the quorum is two votes so we now should have "quorum in progress" state for the shard
		err = requestOfItself(node, t.Context(), &validCertRequest)
		require.NoError(t, err)
		if assert.Contains(t, node.incomingRequests.store, key) {
			irs := node.incomingRequests.store[key]
			require.NotEmpty(t, irs.nodeRequest)
			require.NotEmpty(t, irs.requests)
		}

		// add valid request from another node, should reach consensus...
		cr := validCertRequest
		cr.NodeID = nodeID2
		require.NoError(t, cr.Sign(signer2))
		// ...but CM returns error
		err = requestOfItself(node, t.Context(), &cr)
		require.ErrorIs(t, err, expErr)
		// failure to send to CM should clear the Incoming Request Buffer
		if assert.Contains(t, node.incomingRequests.store, key) {
			irs := node.incomingRequests.store[key]
			require.Empty(t, irs.nodeRequest)
			require.Empty(t, irs.requests)
		}
	})

	// #665: the first hand-over of a decided outcome to the leader can be lost (the closing epoch of a root handoff admits only empty
	// blocks); a node repeating its byte-identical request gets the hand-over repeated, and only that.
	t.Run("a repeated identical request of a decided, uncertified outcome is handed over again", func(t *testing.T) {
		var handed []consensus.IRChangeRequest
		cm := &mockConsensusManager{
			shardInfo: func(types.PartitionID, types.ShardID) (*storage.ShardInfo, error) { return si, nil },
			requestCert: func(_ context.Context, cr consensus.IRChangeRequest) error {
				handed = append(handed, cr)
				return nil
			},
		}
		node, err := New(&nwPeer, partNet, cm, testobservability.Default(t))
		require.NoError(t, err)
		second := validCertRequest
		second.NodeID = nodeID2
		require.NoError(t, second.Sign(signer2))
		require.NoError(t, requestOfItself(node, t.Context(), &validCertRequest))
		require.NoError(t, requestOfItself(node, t.Context(), &second))
		require.Len(t, handed, 1, "the quorum is handed over once")

		old := redeliverMinInterval
		t.Cleanup(func() { redeliverMinInterval = old })

		redeliverMinInterval = time.Hour
		require.NoError(t, requestOfItself(node, t.Context(), &validCertRequest))
		require.Len(t, handed, 1, "not again within the minimum interval")

		redeliverMinInterval = 0
		require.NoError(t, requestOfItself(node, t.Context(), &validCertRequest))
		require.Len(t, handed, 2, "a byte-identical repeat hands the outcome over again")
		require.Equal(t, handed[0], handed[1], "with the same reason and evidence")
		require.Equal(t, consensus.Quorum, handed[1].Reason)
		require.Len(t, handed[1].Requests, 2)

		// another request of the same node in the round is not a repeat: it stays refused as stale and hands nothing over
		changed := validCertRequest
		changed.BlockSize++
		require.NoError(t, changed.Sign(signer))
		require.NoError(t, requestOfItself(node, t.Context(), &changed))
		require.Len(t, handed, 2)

		// once the outcome is certified the buffer is cleared and a repeat is an ordinary new request
		node.incomingRequests.Clear(t.Context(), validCertRequest.PartitionID, validCertRequest.ShardID)
		require.NoError(t, requestOfItself(node, t.Context(), &validCertRequest))
		require.Len(t, handed, 2, "a lone request of a new round decides nothing")
	})

	t.Run("success, quorum", func(t *testing.T) {
		certReqCalls := 0
		cm := &mockConsensusManager{
			shardInfo: func(partition types.PartitionID, shard types.ShardID) (*storage.ShardInfo, error) {
				return si, nil
			},
			requestCert: func(ctx context.Context, cr consensus.IRChangeRequest) error {
				require.Equal(t, validCertRequest.PartitionID, cr.Partition)
				require.Equal(t, validCertRequest.ShardID, cr.Shard)
				require.Equal(t, consensus.Quorum, cr.Reason)
				certReqCalls++
				return nil
			},
		}
		key := partitionShard{validCertRequest.PartitionID, validCertRequest.ShardID.Key()}

		node, err := New(&nwPeer, partNet, cm, testobservability.Default(t))
		require.NoError(t, err)
		require.NotContains(t, node.incomingRequests.store, key)

		// the quorum is two votes so we now should have "quorum in progress" state for the shard
		err = requestOfItself(node, t.Context(), &validCertRequest)
		require.NoError(t, err)
		require.EqualValues(t, 0, certReqCalls, "unexpected request to certify")
		if assert.Contains(t, node.incomingRequests.store, key) {
			irs := node.incomingRequests.store[key]
			require.Len(t, irs.nodeRequest, 1)
			require.Len(t, irs.requests, 1)
		}

		// second request
		cr := validCertRequest
		cr.NodeID = nodeID2
		require.NoError(t, cr.Sign(signer2))
		err = requestOfItself(node, t.Context(), &cr)
		require.NoError(t, err)
		require.EqualValues(t, 1, certReqCalls, "expected request to be sent to CM")
		// the Request Buffer should still have data for the shard - will be cleared when CResp is sent
		if assert.Contains(t, node.incomingRequests.store, key) {
			irs := node.incomingRequests.store[key]
			assert.Len(t, irs.nodeRequest, 2)
			assert.Len(t, irs.requests, 1)
		}

		// send one more request - but quorum is already achieved
		// should log following DBG message and return nil error
		// dropping stale block certification request (<status>) for partition %s
		err = requestOfItself(node, t.Context(), &cr)
		require.NoError(t, err)
		require.EqualValues(t, 1, certReqCalls, "unexpected request to certify when quorum is already achieved")
		if assert.Contains(t, node.incomingRequests.store, key) {
			irs := node.incomingRequests.store[key]
			assert.Len(t, irs.nodeRequest, 2)
			assert.Len(t, irs.requests, 1)
		}
	})

	t.Run("success, no quorum", func(t *testing.T) {
		certReqCalls := 0
		cm := &mockConsensusManager{
			shardInfo: func(partition types.PartitionID, shard types.ShardID) (*storage.ShardInfo, error) {
				return si, nil
			},
			requestCert: func(ctx context.Context, cr consensus.IRChangeRequest) error {
				require.Equal(t, validCertRequest.PartitionID, cr.Partition)
				require.Equal(t, validCertRequest.ShardID, cr.Shard)
				require.Equal(t, consensus.QuorumNotPossible, cr.Reason, "certification reason")
				certReqCalls++
				return nil
			},
		}
		key := partitionShard{validCertRequest.PartitionID, validCertRequest.ShardID.Key()}

		node, err := New(&nwPeer, partNet, cm, testobservability.Default(t))
		require.NoError(t, err)
		require.NotContains(t, node.incomingRequests.store, key)

		// the quorum is two votes so we now should have "quorum in progress" state for the shard
		err = requestOfItself(node, t.Context(), &validCertRequest)
		require.NoError(t, err)
		require.EqualValues(t, 0, certReqCalls, "unexpected request to certify")
		if assert.Contains(t, node.incomingRequests.store, key) {
			irs := node.incomingRequests.store[key]
			assert.Len(t, irs.nodeRequest, 1)
			assert.Len(t, irs.requests, 1)
			assert.Equal(t, QuorumInProgress, irs.qState)
		}

		// send different cert request, should make it impossible to get quorum
		cr := validCertRequest
		cr.BlockSize++
		cr.NodeID = nodeID2
		require.NoError(t, cr.Sign(signer2))
		err = requestOfItself(node, t.Context(), &cr)
		require.NoError(t, err)
		require.EqualValues(t, 1, certReqCalls, "expected request to certify")
		if assert.Contains(t, node.incomingRequests.store, key) {
			irs := node.incomingRequests.store[key]
			assert.Len(t, irs.nodeRequest, 2)
			assert.Len(t, irs.requests, 2)
			assert.Equal(t, QuorumNotPossible, irs.qState)
		}
	})
}

func Test_handleConsensus(t *testing.T) {
	nwPeer := network.Peer{}
	partNet := mockPartitionNet{}

	t.Run("context cancelled", func(t *testing.T) {
		cm := mockConsensusManager{}

		done := make(chan struct{})
		node, err := New(&nwPeer, partNet, cm, testobservability.Default(t))
		require.NoError(t, err)

		ctx, cancel := context.WithCancel(t.Context())
		go func() {
			defer close(done)
			require.ErrorIs(t, node.handleConsensus(ctx), context.Canceled)
		}()

		time.AfterFunc(100*time.Millisecond, cancel)
		select {
		case <-done:
		case <-time.After(1000 * time.Millisecond):
			t.Error("msg loop didn't quit within timeout")
		}
	})

	t.Run("message chan closed", func(t *testing.T) {
		cm := mockConsensusManager{certificationResult: make(chan *certification.CertificationResponse)}

		done := make(chan struct{})
		node, err := New(&nwPeer, partNet, cm, testobservability.Default(t))
		require.NoError(t, err)

		go func() {
			defer close(done)
			require.EqualError(t, node.handleConsensus(t.Context()), `consensus channel closed`)
		}()

		close(cm.certificationResult)
		select {
		case <-done:
		case <-time.After(1000 * time.Millisecond):
			t.Error("msg loop didn't quit within timeout")
		}
	})

	t.Run("success", func(t *testing.T) {
		nodeID := generateNodeID(t).String()
		cr := validCertificationResponse(t)

		cm := mockConsensusManager{certificationResult: make(chan *certification.CertificationResponse)}

		rspSent := make(chan struct{})
		partNet := mockPartitionNet{
			send: func(ctx context.Context, msg any, receivers ...p2peer.ID) error {
				defer close(rspSent)
				require.Equal(t, &cr, msg)
				return nil
			},
		}

		node, err := New(&nwPeer, partNet, cm, testobservability.Default(t))
		require.NoError(t, err)

		handled := make(chan error, 1)
		go func() {
			handled <- node.handleConsensus(t.Context())
		}()

		// normally node gets subscribed by sending Certification Request, here we
		// use shortcut to subscribe directly so that the partitionNet.Send gets called
		require.NoError(t, node.subscription.Subscribe(cr.Partition, cr.Shard, nodeID))

		// manually add the node into request buffer so that we can check was it reset
		req := certification.BlockCertificationRequest{
			PartitionID: cr.Partition,
			ShardID:     cr.Shard,
			NodeID:      nodeID,
			InputRecord: &types.InputRecord{},
		}
		tb := mockQuorumInfo{nodeCount: 1, quorum: 1}
		qs, _, err := node.incomingRequests.Add(t.Context(), &req, tb)
		require.NoError(t, err)
		require.Equal(t, QuorumAchieved, qs)

		// trigger the consensus handler (ie the Consensus Manager sends Cert Response)
		cm.certificationResult <- &cr
		close(cm.certificationResult)

		// The send runs asynchronously. Wait for the handler itself before checking the reset.
		select {
		case err := <-handled:
			require.EqualError(t, err, "consensus channel closed")
		case <-time.After(time.Second):
			t.Fatal("consensus handler did not finish")
		}

		select {
		case <-rspSent:
			// check that the incoming requests status has been reset
			qs = node.incomingRequests.IsConsensusReceived(cr.Partition, cr.Shard, tb)
			require.Equal(t, QuorumInProgress, qs)
		case <-time.After(1000 * time.Millisecond):
			t.Error("msg loop didn't quit within timeout")
		}
	})
}

type mockQuorumInfo struct {
	nodeCount, quorum uint64
}

func (qi mockQuorumInfo) MemberCount() int                    { return int(qi.nodeCount) }
func (qi mockQuorumInfo) TotalWeight() uint64                 { return qi.nodeCount }
func (qi mockQuorumInfo) Threshold() uint64                   { return qi.quorum }
func (qi mockQuorumInfo) SignerWeight(string) (uint64, error) { return 1, nil }
func (qi mockQuorumInfo) Identity() string                    { return "mock" }

func newMockPartitionNet() (mockPartitionNet, chan any) {
	nwc := make(chan any, 1)
	return mockPartitionNet{
		recCh: func() <-chan any { return nwc },
	}, nwc
}

type mockPartitionNet struct {
	send  func(ctx context.Context, msg any, receivers ...p2peer.ID) error
	recCh func() <-chan any
}

func (pn mockPartitionNet) Send(ctx context.Context, msg any, receivers ...p2peer.ID) error {
	return pn.send(ctx, msg, receivers...)
}

func (pn mockPartitionNet) SendCertificationResponse(ctx context.Context, cr *certification.CertificationResponse, receivers ...p2peer.ID) error {
	return pn.send(ctx, cr, receivers...)
}

func (pn mockPartitionNet) ReceivedChannel() <-chan any { return pn.recCh() }

// TakeOrigin names the node of the message: in these tests every node speaks for itself.
func (pn mockPartitionNet) TakeOrigin(msg any) (p2peer.ID, uint64, bool) {
	switch m := msg.(type) {
	case *handshake.Handshake:
		return hostOf(m.NodeID), 0, true
	case *certification.BlockCertificationRequest:
		return hostOf(m.NodeID), 0, true
	}
	return "", 0, false
}

func hostOf(nodeID string) p2peer.ID {
	id, _ := p2peer.Decode(nodeID)
	return id
}

// handshakeOfItself and requestOfItself hand a node a message sent by the host it names.
func handshakeOfItself(v *Node, ctx context.Context, m *handshake.Handshake) error {
	return v.onHandshake(ctx, hostOf(m.NodeID), m)
}

func requestOfItself(v *Node, ctx context.Context, m *certification.BlockCertificationRequest) error {
	if m == nil {
		return v.onBlockCertificationRequest(ctx, "", nil)
	}
	return v.onBlockCertificationRequest(ctx, hostOf(m.NodeID), m)
}

type mockConsensusManager struct {
	certificationResult chan *certification.CertificationResponse
	shardInfo           func(partition types.PartitionID, shard types.ShardID) (*storage.ShardInfo, error)
	requestCert         func(ctx context.Context, cr consensus.IRChangeRequest) error
	run                 func(ctx context.Context) error
}

func (cm mockConsensusManager) ShardInfo(partition types.PartitionID, shard types.ShardID) (*storage.ShardInfo, error) {
	return cm.shardInfo(partition, shard)
}

func (cm mockConsensusManager) CertificationResult() <-chan *certification.CertificationResponse {
	return cm.certificationResult
}

func (cm mockConsensusManager) RequestCertification(ctx context.Context, cr consensus.IRChangeRequest) error {
	return cm.requestCert(ctx, cr)
}

func (cm mockConsensusManager) Run(ctx context.Context) error { return cm.run(ctx) }

// creates "valid looking" certification response
func validCertificationResponse(t *testing.T) certification.CertificationResponse {
	certResp := certification.CertificationResponse{
		Partition: 8,
		Shard:     types.ShardID{},
		UC: types.UnicityCertificate{
			InputRecord: &types.InputRecord{
				Hash:      test.RandomBytes(32),
				BlockHash: test.RandomBytes(32),
			},
			UnicityTreeCertificate: &types.UnicityTreeCertificate{
				Version:   1,
				Partition: 8,
			},
		},
	}
	require.NoError(t,
		certResp.SetTechnicalRecord(certification.TechnicalRecord{
			Round:    99,
			Epoch:    8,
			Leader:   "1",
			StatHash: []byte{1},
			FeeHash:  []byte{2},
		}))
	require.NoError(t, certResp.IsValid())
	return certResp
}

func newMockShardInfo(t *testing.T, nodeID string, nodeSigningPubKey []byte, certResp certification.CertificationResponse) *storage.ShardInfo {
	shardConf := &types.PartitionDescriptionRecord{
		Validators: []*types.NodeInfo{{NodeID: nodeID, SigKey: nodeSigningPubKey, Stake: 1}},
	}
	si, err := storage.NewShardInfo(shardConf, crypto.SHA256)
	require.NoError(t, err)
	si.LastCR = &certResp
	return si
}

// After a supersession installs the exact recovery K, a validator of the superseded set that K does not name (the H3 lane's evm6) is no longer a
// member of the installed configuration. The root refuses it at the handshake (no response, no subscription) and refuses its certification request
// (the late acknowledgement), each by the typed membership error; the same request, signed by the same key, is valid against the superseded set,
// and a validator K keeps is served throughout. Each refusal differs from its control in the installed configuration only.
// Scope: the mock consensus manager has no RequestViewSource, so this pins the handshake and the committed-ShardInfo request path. Under an
// activated view the request goes through collectUnderView, whose membership refusal is pinned in node_view_test.go
// (TestCollectorRefusesStaleRequests, "an unknown signer ...") and in rootchain/consensus/storage/handoff_supersession_test.go.
func Test_aSupersededSetsValidatorIsRefusedByTheRootOnceTheRecoveryIsInstalled(t *testing.T) {
	nwPeer := network.Peer{}
	nopObs := testobservability.NOPObservability()
	kept, joiner, other := generateNodeID(t), generateNodeID(t), generateNodeID(t)
	_, keptVerifier := testsig.CreateSignerAndVerifier(t)
	joinerSigner, joinerVerifier := testsig.CreateSignerAndVerifier(t)
	_, otherVerifier := testsig.CreateSignerAndVerifier(t)
	pub := func(v abcrypto.Verifier) []byte {
		raw, err := v.MarshalPublicKey()
		require.NoError(t, err)
		return raw
	}
	certResp := validCertificationResponse(t)
	certResp.UC.UnicitySeal = &types.UnicitySeal{Timestamp: types.NewTimestamp()}
	require.NoError(t, certResp.SetTechnicalRecord(certification.TechnicalRecord{Round: 3864, Epoch: 2, Leader: kept.String(), StatHash: []byte("state hash"), FeeHash: []byte("fee hash")}))
	conf := func(epoch uint64, validators ...*types.NodeInfo) *storage.ShardInfo {
		si, err := storage.NewShardInfo(&types.PartitionDescriptionRecord{
			Version: 1, NetworkID: 5, PartitionID: certResp.Partition, T2Timeout: 2000 * time.Millisecond, Epoch: epoch, Validators: validators,
		}, crypto.SHA256)
		require.NoError(t, err)
		si.LastCR = &certResp
		si.TR, si.Reference = certResp.Technical, rctypes.ShardReference{Round: 1, Time: certResp.UC.UnicitySeal.Timestamp, Epoch: 1}
		return si
	}
	superseded := conf(2, &types.NodeInfo{NodeID: kept.String(), SigKey: pub(keptVerifier), Stake: 1},
		&types.NodeInfo{NodeID: joiner.String(), SigKey: pub(joinerVerifier), Stake: 1}) // the s=2 set: the joiner is a member
	recovery := conf(3, &types.NodeInfo{NodeID: kept.String(), SigKey: pub(keptVerifier), Stake: 1},
		&types.NodeInfo{NodeID: other.String(), SigKey: pub(otherVerifier), Stake: 1}) // K: the joiner is not named

	installed := superseded
	sends := 0
	partNet := mockPartitionNet{send: func(ctx context.Context, msg any, receivers ...p2peer.ID) error { sends++; return nil }}
	cm := mockConsensusManager{shardInfo: func(types.PartitionID, types.ShardID) (*storage.ShardInfo, error) { return installed, nil }}
	node, err := New(&nwPeer, partNet, cm, nopObs)
	require.NoError(t, err)
	subscribed := func() map[p2peer.ID]int {
		node.subscription.mu.RLock()
		defer node.subscription.mu.RUnlock()
		return maps.Clone(node.subscription.subs[partitionShard{certResp.Partition, certResp.Shard.Key()}])
	}
	handshakeOf := func(id p2peer.ID) *handshake.Handshake {
		return &handshake.Handshake{PartitionID: certResp.Partition, ShardID: certResp.Shard, NodeID: id.String()}
	}
	// a request of the joiner's key that is valid against the superseded set: the lane's late acknowledgement
	request := certification.BlockCertificationRequest{
		PartitionID: certResp.Partition, ShardID: certResp.Shard, NodeID: joiner.String(),
		InputRecord: &types.InputRecord{Version: 1, PreviousHash: nil, Hash: []byte{1}, BlockHash: []byte{2}, SummaryValue: []byte{3}, RoundNumber: 3864, Epoch: 2, Timestamp: certResp.UC.UnicitySeal.Timestamp},
		BlockSize:   1, StateSize: 1,
	}
	require.NoError(t, request.Sign(joinerSigner))
	require.NoError(t, superseded.ValidRequest(&request), "control: the request is valid for the superseded set")

	// controls, superseded set installed: both members are served
	require.NoError(t, handshakeOfItself(node, t.Context(), handshakeOf(joiner)))
	require.NoError(t, handshakeOfItself(node, t.Context(), handshakeOf(kept)))
	require.Equal(t, 2, sends)
	require.Contains(t, subscribed(), joiner)

	// K installed; the joiner's quota is drained, so that a refresh by a refused handshake or request would show
	node.subscription.mu.Lock()
	node.subscription.subs[partitionShard{certResp.Partition, certResp.Shard.Key()}][joiner] = 0
	node.subscription.mu.Unlock()
	installed = recovery
	before := sends
	err = handshakeOfItself(node, t.Context(), handshakeOf(joiner))
	require.ErrorIs(t, err, storage.ErrNodeNotInTrustBase)
	require.ErrorContains(t, err, "node ID is not in active validator set")
	require.Equal(t, before, sends, "the superseded validator receives no certificate at the handshake")
	err = requestOfItself(node, t.Context(), &request)
	require.ErrorIs(t, err, storage.ErrNodeNotInTrustBase, "the late acknowledgement is refused by membership")
	require.Zero(t, subscribed()[joiner], "neither refusal re-subscribes the superseded validator")
	require.NoError(t, handshakeOfItself(node, t.Context(), handshakeOf(kept)), "a validator K keeps is still served")
	require.NoError(t, handshakeOfItself(node, t.Context(), handshakeOf(other)), "and K's other member")
	require.Equal(t, before+3, sends, "one rejection for the refused request (its last certificate) and a response to each of the two members")
}

// The stored leaf values of an aggregator's tree bind the round's reference time, which is the request's input record timestamp: the root
// verifies the proof under that timestamp and under no other.
func Test_theRootVerifiesAnRSMTProofUnderTheRequestsTimestamp(t *testing.T) {
	node, err := New(&network.Peer{}, mockPartitionNet{}, mockConsensusManager{}, testobservability.NOPObservability())
	require.NoError(t, err)
	const tau = 1_755_000_000
	kOld, kNew := [32]byte{0x00}, [32]byte{0x80}
	vOld, declared := []byte("stored value of the earlier round"), bytes.Repeat([]byte{0x77}, 32)
	hOld := rsmt.HashLeaf(kOld, vOld)
	stored := rsmt.LeafValue(declared, tau)
	hNew := rsmt.HashLeaf(kNew, stored[:])
	newRoot := rsmt.HashNode(hOld, hNew, 0, rsmt.PrefixRegion(kOld, 0))
	// post-order: the preserved leaf opened (O_L), the new leaf (L), the junction N(0)
	proof := append([]byte{0x04}, kOld[:]...)
	proof = append(proof, byte(len(vOld)>>8), byte(len(vOld)))
	proof = append(proof, vOld...)
	proof = append(proof, 0x01, 0x02, 0x00)
	env, err := rsmt.EncodeEnvelope([]rsmt.Leaf{{Key: kNew, Value: declared}}, proof)
	require.NoError(t, err)

	target := zkTarget{partition: 9, params: map[string]string{"proof_type": "aggregator_rsmt_v1"}}
	req := func(timestamp uint64) *certification.BlockCertificationRequest {
		return &certification.BlockCertificationRequest{PartitionID: 9, ZkProof: env, BlockSize: 1, InputRecord: &types.InputRecord{
			PreviousHash: hOld[:], Hash: newRoot[:], BlockHash: []byte{1}, Timestamp: timestamp, RoundNumber: 7}}
	}
	require.NoError(t, node.verifyZKProof(t.Context(), req(tau), target), "the proof of the round's own reference time verifies")
	wrongSize := req(tau)
	wrongSize.BlockSize = 2
	require.ErrorIs(t, node.verifyZKProof(t.Context(), wrongSize, target), zkverifier.ErrProofVerificationFailed)
	err = node.verifyZKProof(t.Context(), req(tau+1), target)
	require.ErrorIs(t, err, zkverifier.ErrProofVerificationFailed, "another timestamp is not the round's reference time")
	require.ErrorIs(t, node.verifyZKProof(t.Context(), req(0), target), zkverifier.ErrProofVerificationFailed)
}

// The lanes (scripts/f8-mixed-lane.sh) count the roots' verified proofs per shard from this line: its text, the verifier's type and the proof size.
func Test_theRootLogsEachCheckedProofForTheLanes(t *testing.T) {
	node, err := New(&network.Peer{}, mockPartitionNet{}, mockConsensusManager{}, testobservability.NOPObservability())
	require.NoError(t, err)
	var out bytes.Buffer
	node.log = slog.New(slog.NewTextHandler(&out, &slog.HandlerOptions{Level: slog.LevelDebug}))
	const tau = 1_755_000_000
	valid := bytes.Repeat([]byte{0x77}, 32)
	kOld, kNew := [32]byte{0x00}, [32]byte{0x80}
	vOld := []byte("stored value of the earlier round")
	hOld := rsmt.HashLeaf(kOld, vOld)
	stored := rsmt.LeafValue(valid, tau)
	newRoot := rsmt.HashNode(hOld, rsmt.HashLeaf(kNew, stored[:]), 0, rsmt.PrefixRegion(kOld, 0))
	proof := append([]byte{0x04}, kOld[:]...)
	proof = append(proof, byte(len(vOld)>>8), byte(len(vOld)))
	proof = append(proof, vOld...)
	proof = append(proof, 0x01, 0x02, 0x00)
	env, err := rsmt.EncodeEnvelope([]rsmt.Leaf{{Key: kNew, Value: valid}}, proof)
	require.NoError(t, err)
	req := &certification.BlockCertificationRequest{PartitionID: 9, ZkProof: env, BlockSize: 1, InputRecord: &types.InputRecord{
		PreviousHash: hOld[:], Hash: newRoot[:], BlockHash: []byte{1}, Timestamp: tau, RoundNumber: 7}}
	require.NoError(t, node.verifyZKProof(t.Context(), req, zkTarget{partition: 9, params: map[string]string{"proof_type": "aggregator_rsmt_v1"}}))
	line := ""
	for _, l := range strings.Split(out.String(), "\n") {
		if strings.Contains(l, "Verifying ZK proof") {
			line = l
		}
	}
	require.NotEmpty(t, line, "the line the lanes count")
	require.Contains(t, line, "verifier_type=aggregator_rsmt_v1")
	require.Contains(t, line, fmt.Sprintf("proof_size=%d", len(env)))
	require.Contains(t, line, "shard.partition=9")
}

// a shard whose last certification is older than other shards' keeps its own sidecar: the handshake re-delivers exactly the original response, view
// bytes included (uc-consolidation)
func Test_onHandshake_redeliversTheOriginalSidecar(t *testing.T) {
	nopObs := testobservability.NOPObservability()
	nwPeer := network.Peer{}
	nodeID := generateNodeID(t)
	certResp := validCertificationResponse(t)
	signer, err := abcrypto.NewInMemorySecp256K1Signer()
	require.NoError(t, err)
	verifier, err := signer.Verifier()
	require.NoError(t, err)
	publicKey, err := verifier.MarshalPublicKey()
	require.NoError(t, err)

	own := certResp
	own.PartitionView = []byte{0x83, 0x01, 0x01, 0x80}
	var sent any
	partNet := mockPartitionNet{
		send: func(ctx context.Context, msg any, receivers ...p2peer.ID) error {
			sent = msg
			return nil
		},
	}
	cm := mockConsensusManager{
		shardInfo: func(partition types.PartitionID, shard types.ShardID) (*storage.ShardInfo, error) {
			return newMockShardInfo(t, nodeID.String(), publicKey, own), nil
		},
	}
	node, err := New(&nwPeer, partNet, cm, nopObs)
	require.NoError(t, err)
	require.NoError(t, handshakeOfItself(node, t.Context(), &handshake.Handshake{
		PartitionID: own.Partition, ShardID: own.Shard, NodeID: nodeID.String(),
	}))
	got, ok := sent.(*certification.CertificationResponse)
	require.True(t, ok)
	require.Equal(t, []byte{0x83, 0x01, 0x01, 0x80}, got.PartitionView)
	require.Equal(t, own.UC.GetRootRoundNumber(), got.UC.GetRootRoundNumber())
}
