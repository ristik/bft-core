package consensus

import (
	"testing"

	"github.com/libp2p/go-libp2p/core/peer"

	"github.com/stretchr/testify/require"
	q3format "github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/core/network"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/leader"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/internal/testutils/q3fixture"
	"github.com/unicitynetwork/bft-go-base/types"
)

// Route the same authenticated votes to all four roots. Only one can
// propose, but every root holding X must accept the QC, even on maturity.
func TestCollectorCheckedOnCertifiedBlock(t *testing.T) {
	c := newQ3Cluster(t, q3fixture.Options{Assignment: true, Weights: []uint64{1, 1, 1, 1}})
	a := c.activateAll()
	collector := c.firstProposal(a.Slot)
	delayed := true
	for _, r := range c.replicas {
		r.net.ResetSentMessages(network.ProtocolRootProposal)
		pm := r.manager.pacemaker
		pm.Stop()
		late := r == collector || delayed
		if r != collector {
			delayed = false
		}
		if !late {
			pm.setState(t.Context(), pmsRoundMatured)
		}
		for _, voter := range c.replicas[:3] {
			v := c.voteOf(voter)
			require.Equal(t, collector.id(), voter.net.SentMessages(network.ProtocolRootVote)[0].ID)
			require.NoError(t, r.manager.onVoteMsg(t.Context(), v))
		}
		if late {
			require.NotNil(t, pm.RoundQC())
			require.Equal(t, a.Slot+1, pm.GetCurrentRound())
			r.manager.handlePacemakerEvent(t.Context(), pmsRoundMatured)
		}
		require.Equal(t, a.Slot+2, pm.GetCurrentRound())
		qc := r.manager.blockStore().GetHighQc()
		require.Equal(t, a.Slot+1, qc.GetRound())
		next, err := r.manager.proposalLeader(a.Slot+2, qc)
		require.NoError(t, err)
		require.Equal(t, collector.id(), next)
		require.Equal(t, r == collector, len(r.net.SentMessages(network.ProtocolRootProposal)) > 0)
		wrong := *qc.VoteInfo
		wrong.CurrentRootHash = []byte("different branch")
		_, err = r.manager.voteCollector(&wrong)
		require.ErrorContains(t, err, "state root")
	}
}

func TestQCRecoveryDoesNotProposeOnLocalFallback(t *testing.T) {
	c := newRulesClusterOf(t, q3format.Q3ConfigDerived)
	peer := c.roots[0].cm
	qc := peer.blockStore().GetHighQc()
	round := qc.GetRound() + 1
	fallback, err := peer.proposalLeader(round, qc)
	require.NoError(t, err)
	var recovering *ConsensusManager
	for _, r := range c.roots {
		if r.cm.id == fallback {
			recovering = r.cm
		} else {
			peer = r.cm
		}
	}
	require.NotNil(t, recovering)
	// A live peer elected the leader of 41 from QC(39). The three online
	// signers exclude the recovering root, so it cannot have been elected.
	head, err := peer.blockStore().Block(qc.GetRound())
	require.NoError(t, err)
	prev := clone(t, head.BlockData.Qc)
	delete(prev.Signatures, fallback.String())
	require.Len(t, prev.Signatures, 3)
	// Supply the authors before the checkpoint for both elections.
	history := func(round uint64) (*storage.ExecutedBlock, error) {
		return &storage.ExecutedBlock{BlockData: &drctypes.BlockData{Round: round, Author: peer.id.String()}}, nil
	}
	require.NoError(t, peer.leaderSelector.Update(prev, qc.GetRound(), history))
	elected, err := peer.proposalLeader(round, qc)
	require.NoError(t, err)
	require.NotEqual(t, fallback, elected)

	// Recovery at QC(40) only fills the election for 42.
	ctx := t.Context()
	recovering.pacemaker.Reset(ctx, qc.GetRound(), nil, nil)
	defer recovering.pacemaker.Stop()
	require.NoError(t, recovering.leaderSelector.Update(qc, round, history))
	local, err := recovering.proposalLeader(round, qc)
	require.NoError(t, err)
	require.Equal(t, recovering.id, local)
	_, err = recovering.completeRecovery(ctx, qc)
	require.NoError(t, err)
	record, err := recovering.safety.proposalRecord()
	require.NoError(t, err)
	require.False(t, record.Covers(qc.VoteInfo.Epoch, round), "must not reserve a proposal on the local fallback")
}

func TestQCRecoveryResumesTableCollector(t *testing.T) {
	c := newQ3Cluster(t, q3fixture.Options{Assignment: true, Weights: []uint64{1, 1, 1, 1}})
	a := c.activateAll()
	collector := c.firstProposal(a.Slot)
	collector.net.ResetSentMessages(network.ProtocolRootProposal)
	cm := collector.manager
	for _, voter := range c.replicas[:3] {
		_, _, err := cm.pacemaker.RegisterVote(c.voteOf(voter), cm.voteQuorumInfo())
		require.NoError(t, err)
	}
	qc := cm.pacemaker.RoundQC()
	require.NotNil(t, qc)
	_, err := cm.completeRecovery(t.Context(), qc)
	require.NoError(t, err)
	next := collector.net.WaitRootProposal(t)
	require.Equal(t, qc.GetRound()+1, next.Block.Round)
	require.Equal(t, qc.VoteInfo, next.Block.Qc.VoteInfo)
}

func TestVotesBeforeBlockUseExistingRecovery(t *testing.T) {
	c := newQ3Cluster(t, q3fixture.Options{Assignment: true, Weights: []uint64{1, 1, 1, 1}})
	a := c.activateAll()
	target := c.replicas[3]
	cm := target.manager
	first, err := cm.proposalLeader(a.Slot+1, nil)
	require.NoError(t, err)
	c.byID(first).manager.processNewRoundEvent(t.Context())
	x := c.byID(first).net.WaitRootProposal(t)
	cm.pacemaker.Stop()
	cm.pacemaker.setState(t.Context(), pmsRoundMatured)
	for i, r := range c.replicas[:3] {
		require.NoError(t, r.manager.onProposalMsg(t.Context(), x))
		err = cm.onVoteMsg(t.Context(), c.voteOf(r))
		if i < 2 {
			require.NoError(t, err)
			require.False(t, cm.recovery.InRecovery())
			require.Empty(t, target.net.SentMessages(network.ProtocolRootStateReq))
		}
	}
	require.ErrorContains(t, err, "not accepted")
	require.Equal(t, x.Block.Round, cm.recovery.ToRound())
	require.NotEmpty(t, target.net.SentMessages(network.ProtocolRootStateReq))
	require.Empty(t, cm.voteBuffer)
	require.Equal(t, x.Block.Round, cm.pacemaker.GetCurrentRound())
}

// Leave the target owner out of each certificate through target-2.
func (c *q3Cluster) omitUntil(slot, target uint64) (peer.ID, *abdrc.ProposalMsg) {
	t := c.t
	selector := c.heavy().manager.leaderSelector.(*leader.EpochReputation)
	owner, err := selector.LeaderForParent(nil, target)
	require.NoError(t, err)
	// advance collects in slice order and stops on quorum.
	for i, r := range c.replicas {
		if r.id() == owner {
			c.replicas[i], c.replicas[3] = c.replicas[3], r
			break
		}
	}
	c.firstProposal(slot)
	proposals := []*abdrc.ProposalMsg{c.proposal}
	for proposals[len(proposals)-1].Block.Round < target-1 {
		c.advance(&proposals)
		// No certification delivery loop runs in this harness.
		for _, r := range c.replicas {
			select {
			case <-r.manager.ucSink:
			default:
			}
		}
	}
	return owner, proposals[len(proposals)-1]
}

// Give every proposal to all roots, but assemble each QC from the same
// three votes. At the first possible reassignment the held request, every
// vote and the next proposal must all name the same substitute.
func TestRetainedRequestFollowsFirstReassignment(t *testing.T) {
	c := newQ3Cluster(t, q3fixture.Options{Assignment: true, Weights: []uint64{1, 1, 1, 1}})
	for _, r := range c.replicas {
		selectRuntimeRequestHistory(t, r)
	}
	a := c.activateAll()
	target := a.Slot + 1 + 32 + 8
	owner, x := c.omitUntil(a.Slot, target)
	var recipient *q3Replica
	for _, r := range c.replicas {
		r.net.ResetSentMessages(network.ProtocolRootVote)
		require.NoError(t, r.manager.onProposalMsg(t.Context(), x))
		votes := r.net.SentMessages(network.ProtocolRootVote)
		require.Len(t, votes, 1)
		if recipient == nil {
			recipient = c.byID(votes[0].ID)
		}
		require.Equal(t, recipient.id(), votes[0].ID)
	}
	require.NotEqual(t, owner, recipient.id())
	cm := recipient.manager
	req := retentionProof(t, recipient)
	key := types.PartitionShardID{PartitionID: req.Partition, ShardID: req.Shard.Key()}
	cm.retained = map[types.PartitionShardID]*retainedRequest{key: {msg: &abdrc.IrChangeReqMsg{Author: cm.id.String(), IrChangeReq: req}, sentAt: target - 2}}
	cm.forwardOnRoundEntry(t.Context())
	require.True(t, cm.irReqBuffer.IsChangeInBuffer(req.Partition, req.Shard))
	cm.pacemaker.setState(t.Context(), pmsRoundMatured)
	for _, r := range c.replicas[:3] {
		require.NoError(t, cm.onVoteMsg(t.Context(), c.voteOf(r)))
	}
	next := recipient.net.WaitRootProposal(t)
	require.Equal(t, target, next.Block.Round)
	require.Equal(t, recipient.id().String(), next.Block.Author)
	require.Contains(t, next.Block.Payload.Requests, req)
	require.NoError(t, c.byID(owner).manager.onProposalMsg(t.Context(), next))
}
