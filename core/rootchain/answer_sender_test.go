package rootchain

import (
	"context"
	"errors"
	"testing"
	"time"

	p2peer "github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/core/network"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/network/protocol/handshake"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	testobservability "github.com/unicitynetwork/bft-core/internal/testutils/observability"
	testsig "github.com/unicitynetwork/bft-core/internal/testutils/sig"
	"github.com/unicitynetwork/bft-go-base/types"
)

type countingOffers struct{ resets int }

func (*countingOffers) Offer(p2peer.ID, uint64) ([][]byte, func()) { return nil, nil }
func (o *countingOffers) Reset(p2peer.ID)                          { o.resets++ }

type answerFixture struct {
	node      *Node
	validator p2peer.ID
	last      certification.CertificationResponse
	answers   []p2peer.ID
}

func newAnswerFixture(t *testing.T) *answerFixture {
	f := &answerFixture{validator: generateNodeID(t), last: validCertificationResponse(t)}
	_, verifier := testsig.CreateSignerAndVerifier(t)
	key, err := verifier.MarshalPublicKey()
	require.NoError(t, err)
	net := mockPartitionNet{send: func(_ context.Context, _ any, to ...p2peer.ID) error {
		f.answers = append(f.answers, to...)
		return nil
	}}
	cm := mockConsensusManager{shardInfo: func(types.PartitionID, types.ShardID) (*storage.ShardInfo, error) {
		return newMockShardInfo(t, f.validator.String(), key, f.last), nil
	}}
	f.node, err = New(&network.Peer{}, net, cm, testobservability.NOPObservability())
	require.NoError(t, err)
	return f
}

func (f *answerFixture) handshake(from p2peer.ID) error {
	return f.node.handlePartitionMsg(context.Background(), from, &handshake.Handshake{PartitionID: f.last.Partition, ShardID: f.last.Shard, NodeID: f.validator.String()})
}

// The root answers the node that sent a message, and only in its own name.
func TestAnswersGoToTheSender(t *testing.T) {
	f := newAnswerFixture(t)
	offers := &countingOffers{}
	f.node.offers = offers
	other := generateNodeID(t)
	request := func(nodeID string) *certification.BlockCertificationRequest {
		return &certification.BlockCertificationRequest{PartitionID: f.last.Partition, ShardID: f.last.Shard, NodeID: nodeID,
			InputRecord: &types.InputRecord{Version: 1, RoundNumber: 1, Timestamp: 1}, Signature: []byte{1}}
	}
	for _, from := range []p2peer.ID{other, ""} {
		require.ErrorIs(t, f.handshake(from), errNotFromNamedNode)
		require.ErrorIs(t, f.node.handlePartitionMsg(t.Context(), from, request(f.validator.String())), errNotFromNamedNode)
	}
	require.Empty(t, f.answers)
	require.Zero(t, offers.resets)
	require.Empty(t, f.node.subscription.subs)

	require.NoError(t, f.handshake(f.validator))
	require.Equal(t, []p2peer.ID{f.validator}, f.answers)
	require.Equal(t, 1, offers.resets)
	require.Error(t, f.node.handlePartitionMsg(t.Context(), f.validator, request(f.validator.String())))
	require.Len(t, f.answers, 2, "a refused request of its own brings the last certificate")
	require.Error(t, f.node.handlePartitionMsg(t.Context(), other, request(other.String())))
	require.Equal(t, []p2peer.ID{f.validator, f.validator, other}, f.answers, "also to a node that is no validator yet")
}

// A request held for the next round is still its sender's when it is refused later.
func TestHeldRequestKeepsItsSender(t *testing.T) {
	b, from := newEarlyRequests(), generateNodeID(t)
	req := &certification.BlockCertificationRequest{PartitionID: 1, NodeID: from.String(), InputRecord: &types.InputRecord{Version: 1, RoundNumber: 5}}
	v := &Node{early: b, consensusManager: mockConsensusManager{}}
	require.NoError(t, v.holdNearFuture(req, &heldOrigin{from: from}, 0, nil, 1))
	held := b.take(1, types.ShardID{})
	require.Len(t, held, 1)
	require.Equal(t, from, held[0].origin.from)
}

// A starting node's handshakes are all answered; one that keeps sending them gets one answer in handshakeEvery.
func TestHandshakesAreAnsweredAtALimitedRate(t *testing.T) {
	f := newAnswerFixture(t)
	now := time.Now()
	f.node.handshakes.now = func() time.Time { return now }
	for range 3 { // three restarts in a row, each with the first handshakes of the start
		for range 3 {
			require.NoError(t, f.handshake(f.validator))
			now = now.Add(2 * time.Second)
		}
	}
	for range handshakeBurst {
		require.NoError(t, f.handshake(f.validator))
	}
	require.ErrorContains(t, f.handshake(f.validator), "too often")
	require.Len(t, f.answers, 9+handshakeBurst)
	require.True(t, f.node.handshakes.allow(generateNodeID(t)), "each node has its own limit")
	now = now.Add(handshakeEvery)
	require.NoError(t, f.handshake(f.validator))
	require.Error(t, f.handshake(f.validator))
	now = now.Add(time.Minute)
	require.True(t, f.node.handshakes.allow(generateNodeID(t)))
	require.Len(t, f.node.handshakes.free, 1, "quiet nodes are forgotten")
}

// A validator that submits nothing gets every certificate of its shard, one in each root round: it renews its subscription with a handshake
// for each (Test_RenewalDoesNotLoopAgainstTheRealHandshake counts them at the real node), and starts again twice on the way.
func TestAValidatorThatSubmitsNothingGetsEveryCertificate(t *testing.T) {
	for _, round := range []time.Duration{shortestRootRound, 480 * time.Millisecond, 800 * time.Millisecond} {
		t.Run(round.String(), func(t *testing.T) {
			f := newAnswerFixture(t)
			now := time.Now()
			f.node.handshakes.now = func() time.Time { return now }
			require.NoError(t, f.handshake(f.validator))
			for i := range int(10 * time.Minute / round) {
				now = now.Add(round)
				if i == 100 || i == 102 {
					for range handshakesOfStart {
						require.NoError(t, f.handshake(f.validator))
					}
				}
				before := len(f.answers)
				f.node.subscription.Send(t.Context(), &f.last)
				f.node.subscription.sending.Wait()
				require.Len(t, f.answers, before+1, "certificate %d", i)
				require.NoError(t, f.handshake(f.validator), "certificate %d", i)
			}
		})
	}
}

func TestShardValidatorsFollowTheSource(t *testing.T) {
	a, b, c := generateNodeID(t), generateNodeID(t), generateNodeID(t)
	list, err := []string{a.String(), "not a host"}, error(nil)
	v := NewShardValidators(func() ([]string, error) { return list, err })
	require.True(t, v.Known(a))
	require.False(t, v.Known(b))
	list = []string{b.String(), c.String()}
	v.refresh()
	require.False(t, v.Known(a))
	require.True(t, v.Known(b))
	list, err = nil, errors.New("in recovery")
	v.refresh()
	require.True(t, v.Known(c), "the last list stays")
	require.False(t, NewShardValidators(func() ([]string, error) { return nil, err }).Known(a))
}
