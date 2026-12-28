package consensus

import (
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-go-base/types"

	"github.com/unicitynetwork/bft-core/core/network"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
)

// Give the three roots one proposal after the gap. Then it is the turn of
// the root that alone committed the shard change. No luck of the draw.
type aheadTurns struct {
	constLeader
	bridge uint64
	other  peer.ID
}

func (s aheadTurns) GetLeaderForRound(r uint64) (peer.ID, error) {
	if r == s.bridge {
		return s.other, nil
	}
	return s.leader, nil
}

func TestAheadLeaderExtendsTheSameShardState(t *testing.T) {
	c := newAnchorCluster(t)
	ctx := t.Context()
	c.advance()
	last := c.advance()
	id, err := firstReplica(c.replicas).manager.leaderSelector.GetLeaderForRound(last.Block.Round)
	require.NoError(t, err)
	ahead := c.replicas[id]
	delete(c.replicas, id)
	committed := last.Block.Round - 2
	require.Equal(t, committed, ahead.manager.blockStore().CommittedRound())
	// Drain the first certificate batch, as the live manager would.
	require.NotEmpty(t, ahead.manager.ucSink)
	<-ahead.manager.ucSink
	// Pass the round threshold even at the ahead root. The three
	// time out with the older QC. No block has to be recovered.
	window := t2TimeoutToRootRounds(2500*time.Millisecond, ahead.manager.params.BlockRate/2)
	m := committed + window + 3
	turns := aheadTurns{constLeader: constLeader{leader: id, nodes: ahead.manager.Validators()}, bridge: m, other: firstReplica(c.replicas).manager.id}
	ahead.manager.leaderSelector = turns
	for _, r := range c.replicas {
		r.manager.leaderSelector = turns
		require.Less(t, r.manager.blockStore().CommittedRound(), committed)
	}
	// Stop every root's clock, so that only this test moves certified time: rounds repeat their parent's time and T2
	// cannot expire by accident. The times set below stay within MaxClockSkew of the stopped clock.
	stopped := types.NewTimestamp()
	for _, r := range c.replicas {
		r.manager.safety.now = func() uint64 { return stopped }
	}
	ahead.manager.safety.now = func() uint64 { return stopped }
	for round := last.Block.Round - 1; round < m; round++ {
		var msgs []*abdrc.TimeoutMsg
		for _, r := range c.replicas {
			require.Equal(t, round, r.manager.pacemaker.GetCurrentRound())
			r.net.ResetSentMessages(network.ProtocolRootTimeout)
			r.manager.onLocalTimeout(ctx)
			sent := r.net.SentMessages(network.ProtocolRootTimeout)
			require.NotEmpty(t, sent)
			msgs = append(msgs, sent[0].Message.(*abdrc.TimeoutMsg))
		}
		for _, r := range c.replicas {
			for _, msg := range msgs {
				require.NoError(t, r.manager.onTimeoutMsg(ctx, msg))
			}
		}
	}
	p := c.replicas[turns.other].net.WaitRootProposal(t)
	require.Equal(t, m, p.Block.Round)
	require.Equal(t, committed, p.Block.GetParentRound())
	// One of the three goes offline. The other two and the returning
	// leader all know p. Its QC seals nothing because of the gap.
	for k := range c.replicas {
		if k != turns.other {
			delete(c.replicas, k)
			break
		}
	}
	c.replicas[id] = ahead
	c.proposals = append(c.proposals, p)
	q := c.advance()
	require.Equal(t, id.String(), q.Block.Author)
	require.Equal(t, m, q.Block.GetParentRound())
	require.Zero(t, q.Block.Qc.LedgerCommitInfo.RootChainRoundNumber)
	require.NotContains(t, requestedPartitions(q.Block.Payload), partitionID)
	next := c.advance()
	require.Equal(t, m, next.Block.Qc.LedgerCommitInfo.RootChainRoundNumber)
	// Hold certified time two seconds past the new seal. Even when the
	// round threshold is met, 2.5 seconds requires a third whole second.
	for next.Block.Round < m+window {
		require.NotContains(t, requestedPartitions(next.Block.Payload), partitionID)
		next.Block.Timestamp = p.Block.Timestamp + 2
		require.NoError(t, next.Sign(ahead.manager.safety.signer))
		next = c.advance()
	}
	require.Equal(t, m+window, next.Block.Round)
	require.NotContains(t, requestedPartitions(next.Block.Payload), partitionID)
	next.Block.Timestamp = p.Block.Timestamp + 3
	require.NoError(t, next.Sign(ahead.manager.safety.signer))
	// A fast proposal cannot make its own timeout valid, live or on replay.
	early := clone(t, next)
	early.Block.Payload.Requests = append(early.Block.Payload.Requests, &rctypes.IRChangeReq{Partition: partitionID, CertReason: rctypes.T2Timeout})
	require.NoError(t, early.Sign(ahead.manager.safety.signer))
	follower := c.replicas[turns.other]
	follower.net.ResetSentMessages(network.ProtocolRootVote)
	err = follower.manager.onProposalMsg(ctx, early)
	require.ErrorIs(t, err, rctypes.ErrInvalidRequest)
	require.ErrorContains(t, err, "has not elapsed")
	require.Empty(t, follower.net.SentMessages(network.ProtocolRootVote))
	_, err = follower.manager.blockStore().AddReplay(early.Block, follower.manager.irReqVerifier, nil, nil)
	require.ErrorIs(t, err, rctypes.ErrInvalidRequest)
	require.ErrorContains(t, err, "has not elapsed")

	// Once that timestamp is certified the first eligible child carries T2.
	next = c.advance()
	require.Equal(t, rctypes.T2Timeout, requestedPartitions(next.Block.Payload)[partitionID])
	c.advance()
	for _, r := range c.replicas {
		require.False(t, r.manager.recovery.InRecovery())
		require.GreaterOrEqual(t, r.manager.blockStore().CommittedRound(), m)
	}
}

func TestPendingParentDefersTheRetainedRequest(t *testing.T) {
	f := newRetentionFixture(t)
	cm := f.cm
	cm.leaderSelector = constLeader{leader: cm.id, nodes: cm.Validators()}
	req := f.request(t)
	require.NoError(t, cm.retainRequest(f.ctx, req))
	original, err := types.Cbor.Marshal(req)
	require.NoError(t, err)
	si, err := cm.ShardInfo(partitionID, types.ShardID{})
	require.NoError(t, err)
	parent := *si
	parent.Reference.Inherited = true
	parent.T2Timeout = time.Millisecond
	// A proposal clears its own buffer each time. The ingress still
	// offers the same proof at the next round until it becomes stale.
	for range 6 {
		round := cm.pacemaker.GetCurrentRound() + 1
		parents := storage.NewRequestParents([]byte{1}, parent.Reference.Time+1, &parent)
		require.True(t, cm.irReqBuffer.IsChangeInBuffer(partitionID, types.ShardID{}))
		due, err := cm.t2Timeouts.GetT2Timeouts(round, parents)
		require.NoError(t, err)
		require.Empty(t, due)
		payload, _, ok := cm.ordinaryPayload(f.ctx, round, parents, due, nil, storage.ProfileLegacy, nil)
		require.True(t, ok)
		require.Empty(t, payload.Requests)
		require.Contains(t, cm.retained, f.shard)
		f.nextRound()
	}
	// The next parent is clear and the proof is still current.
	parent.Reference.Inherited = false
	parents := storage.NewRequestParents([]byte{1}, parent.Reference.Time+1, &parent)
	round := cm.pacemaker.GetCurrentRound() + 1
	due, err := cm.t2Timeouts.GetT2Timeouts(round, parents)
	require.NoError(t, err)
	require.Len(t, due, 1)
	payload, _, ok := cm.ordinaryPayload(f.ctx, round, parents, due, nil, storage.ProfileLegacy, nil)
	require.True(t, ok)
	require.Len(t, payload.Requests, 1)
	require.Equal(t, rctypes.Quorum, payload.Requests[0].CertReason)
	got, err := types.Cbor.Marshal(payload.Requests[0])
	require.NoError(t, err)
	require.Equal(t, original, got)
}
