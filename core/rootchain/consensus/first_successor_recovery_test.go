package consensus

import (
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/core/network"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/testutils"
	"github.com/unicitynetwork/bft-core/internal/testutils/q3fixture"
)

func TestFirstSuccessorTwoOnline(t *testing.T) {
	c := newAnchorCluster(t)
	ctx := t.Context()
	first := c.proposals[0]
	next, err := firstReplica(c.replicas).manager.leaderAfter(first.Block.Round)
	require.NoError(t, err)
	proposer, err := peer.Decode(first.Block.Author)
	require.NoError(t, err)
	receiver := c.replicas[next]
	receiver.manager.pacemaker.setState(ctx, pmsRoundMatured)
	require.EqualValues(t, 3, receiver.manager.trustBase.Load().QuorumThreshold)
	require.NotEqual(t, proposer, next)
	for _, r := range []*anchorReplica{c.replicas[proposer], receiver} {
		require.NoError(t, r.manager.onProposalMsg(ctx, first))
		msgs := r.net.SentMessages(network.ProtocolRootVote)
		require.Len(t, msgs, 1)
		require.NoError(t, receiver.manager.onVoteMsg(ctx, msgs[0].Message.(*abdrc.VoteMsg)))
	}
	require.Nil(t, receiver.manager.blockStore().GetHighQc())
	require.Equal(t, c.anchor.Slot, receiver.manager.blockStore().CommittedRound())
	t.Logf("two votes, quorum 3, still anchored at %d", c.anchor.Slot)
}

// The first two proposals are delivered to exactly a quorum. One of those
// three goes offline permanently once the first commit has formed.
func TestFirstSuccessorReturningVoter(t *testing.T) {
	c := newAnchorCluster(t)
	ctx := t.Context()
	a := c.anchor.Slot
	leaders := make(map[peer.ID]bool)
	for r := a + 1; r <= a+3; r++ {
		id, err := firstReplica(c.replicas).manager.leaderSelector.GetLeaderForRound(r)
		require.NoError(t, err)
		leaders[id] = true
	}
	var lag *anchorReplica
	for id, r := range c.replicas {
		if !leaders[id] {
			lag = r
			delete(c.replicas, id)
			break
		}
	}
	require.NotNil(t, lag)
	c.advance()
	third := c.advance()
	require.Equal(t, a+1, c.state().CommittedHead.GetRound())
	collector, err := lag.manager.leaderAfter(a + 3)
	require.NoError(t, err)
	for id := range c.replicas {
		if id != collector {
			delete(c.replicas, id)
			break
		}
	}
	live := map[peer.ID]*anchorReplica{lag.manager.id: lag}
	for id, r := range c.replicas {
		live[id] = r
		r.net.ResetSentMessages(network.ProtocolRootVote)
		require.NoError(t, r.manager.onProposalMsg(ctx, third))
		require.Equal(t, a+1, r.manager.blockStore().CommittedRound())
	}
	require.ErrorContains(t, lag.manager.onProposalMsg(ctx, third), "triggers recovery")
	require.Equal(t, a+2, lag.manager.recovery.ToRound())
	defer lag.manager.recovery.Clear()
	require.Len(t, live, 3)
	for _, r := range c.replicas {
		votes := r.net.SentMessages(network.ProtocolRootVote)
		require.Len(t, votes, 1)
		require.NoError(t, live[collector].manager.onVoteMsg(ctx, votes[0].Message.(*abdrc.VoteMsg)))
	}
	// The initial batch goes to two QC signers. At least one is still up.
	var holder *anchorReplica
	for _, req := range lag.net.SentMessages(network.ProtocolRootStateReq) {
		if holder = c.replicas[req.ID]; holder != nil {
			require.NoError(t, holder.manager.onStateReq(ctx, req.Message.(*abdrc.StateRequestMsg)))
			break
		}
	}
	require.NotNil(t, holder)
	responses := holder.net.SentMessages(network.ProtocolRootStateResp)
	require.Len(t, responses, 1)
	state := clone(t, responses[0].Message.(*abdrc.StateMsg))
	require.NoError(t, lag.manager.onStateResponse(ctx, state))
	require.False(t, lag.manager.recovery.InRecovery())
	require.Equal(t, a+1, lag.manager.blockStore().CommittedRound())
	votes := lag.net.SentMessages(network.ProtocolRootVote)
	require.Len(t, votes, 1)
	live[collector].manager.pacemaker.setState(ctx, pmsRoundMatured)
	require.NoError(t, live[collector].manager.onVoteMsg(ctx, votes[0].Message.(*abdrc.VoteMsg)))
	require.Equal(t, a+2, live[collector].manager.blockStore().CommittedRound())
	t.Logf("returning voter committed %d, quorum advanced to %d", a+1, a+2)
}

func TestFirstSuccessorCheckpointPoll(t *testing.T) {
	c := newQ3Cluster(t, q3fixture.Options{Checkpoint: true})
	a := c.activateAll()
	entry, err := c.heavy().manager.utbStore.Entry(2)
	require.NoError(t, err)
	entryID, err := entry.EntryID()
	require.NoError(t, err)
	follower := newQ3Replica(t, c.f, testutils.NewTestNode(t))
	follower.noCheckpoint, follower.durable, follower.checkpointEntry = true, true, entryID
	follower.mustOpen(true)
	t.Cleanup(follower.close)
	follower.activate()
	m := follower.manager
	require.Equal(t, a, m.epochAnchor)
	c.firstProposal(a.Slot)
	props := []*abdrc.ProposalMsg{c.proposal}
	c.advance(&props)
	c.advance(&props)
	id, err := c.heavy().manager.leaderSelector.GetLeaderForRound(a.Slot + 3)
	require.NoError(t, err)
	state, err := c.byID(id).manager.blockStore().GetState()
	require.NoError(t, err)
	require.Equal(t, a.Slot+1, state.CommittedHead.GetRound())
	now := time.Now()
	m.follow.requested, m.follow.until = id, now.Add(time.Second)
	ok, _, err := m.beginPolledRecovery(t.Context(), state, messageOrigin{from: id, known: true}, now)
	require.NoError(t, err)
	require.True(t, ok)
	defer m.recovery.Clear()
	err = m.onStateResponse(t.Context(), state)
	t.Logf("checkpoint poll target %d, head %d: %v", state.CommittedHead.CommitQc.GetRound(), state.CommittedHead.GetRound(), err)
	require.NoError(t, err)
	require.Equal(t, a.Slot+1, m.blockStore().CommittedRound())
	require.Equal(t, a.Slot+2, m.blockStore().GetHighQc().GetRound())
	require.Empty(t, follower.net.SentMessages(network.ProtocolRootVote))
	require.Zero(t, m.CheckpointStatus().RecoveryJumps)
	follower.close()
	follower.mustOpen(true)
	require.NoError(t, follower.rt.Recover(t.Context()))
	require.Equal(t, a.Slot+1, follower.manager.blockStore().CommittedRound())
	require.Equal(t, a.Slot+2, follower.manager.blockStore().GetHighQc().GetRound())
}

func TestFirstSuccessorRecoveryProof(t *testing.T) {
	c := newAnchorCluster(t)
	c.advance()
	trigger := c.advance()
	state := clone(t, c.state())
	head := state.CommittedHead
	require.Equal(t, c.anchor.Slot+1, head.GetRound())
	// No grandchild: the reply itself must supply the QC that commits the head.
	require.NotEmpty(t, state.Pending)
	state.Pending = state.Pending[:1]
	require.Equal(t, head.GetRound()+1, state.Pending[0].Round)
	r := restartedRoot(t, firstReplica(c.replicas))
	ctx := t.Context()
	require.NoError(t, r.sendRecoveryRequests(ctx, trigger.Block.Qc))
	defer r.recovery.Clear()
	before := r.blockStore()
	for name, edit := range map[string]func(*abdrc.StateMsg){
		"genesis":                func(s *abdrc.StateMsg) { s.CommittedHead.Block.Anchor.GenesisID[0] ^= 1 },
		"state root":             func(s *abdrc.StateMsg) { s.CommittedHead.Block.Anchor.StateRoot[0] ^= 1 },
		"anchor slot":            func(s *abdrc.StateMsg) { s.CommittedHead.Block.Anchor.Slot-- },
		"epoch":                  func(s *abdrc.StateMsg) { s.CommittedHead.Block.Anchor.Epoch++ },
		"head signatures":        func(s *abdrc.StateMsg) { s.CommittedHead.Qc.Signatures = nil },
		"commit signatures":      func(s *abdrc.StateMsg) { s.CommittedHead.CommitQc.Signatures = nil },
		"wrong head certificate": func(s *abdrc.StateMsg) { s.CommittedHead.Qc = s.CommittedHead.CommitQc },
		"head time":              func(s *abdrc.StateMsg) { s.CommittedHead.Block.Timestamp++ },
		"child time":             func(s *abdrc.StateMsg) { s.Pending[0].Timestamp++ },
		"missing child":          func(s *abdrc.StateMsg) { s.Pending = nil },
	} {
		t.Run(name, func(t *testing.T) {
			bad := clone(t, state)
			edit(bad)
			require.Error(t, r.onStateResponse(ctx, bad))
			require.Same(t, before, r.blockStore())
			require.Equal(t, c.anchor, r.blockStore().RootAnchor())
			require.True(t, r.recovery.InRecovery())
		})
	}
	require.NoError(t, r.onStateResponse(ctx, state))
	require.Equal(t, head.GetRound(), r.blockStore().CommittedRound())
	require.Equal(t, head.CommitQc.GetRound(), r.blockStore().GetHighQc().GetRound())
}

// A timeout advances the first ordinary round without changing the anchor.
// The consecutive pair is measured from the first proposal that succeeded.
func TestFirstSuccessorAfterAnchorTimeout(t *testing.T) {
	replicas, a, _ := newAnchorReplicas(t, 4)
	ctx := t.Context()
	selector := firstReplica(replicas).manager.leaderSelector
	first, err := selector.GetLeaderForRound(a.Slot + 1)
	require.NoError(t, err)
	next, err := selector.GetLeaderForRound(a.Slot + 2)
	require.NoError(t, err)
	for id, r := range replicas {
		if id == first {
			continue
		}
		r.manager.onLocalTimeout(ctx)
		timeout := r.net.SentMessages(network.ProtocolRootTimeout)[0].Message.(*abdrc.TimeoutMsg)
		require.NoError(t, replicas[next].manager.onTimeoutMsg(ctx, timeout))
	}
	proposal := replicas[next].net.WaitRootProposal(t)
	require.Equal(t, a, proposal.Block.Anchor)
	require.NotNil(t, proposal.LastRoundTc)
	c := &anchorCluster{t: t, replicas: replicas, anchor: a, proposals: []*abdrc.ProposalMsg{proposal}}
	c.advance()
	c.advance()
	state := c.state()
	require.Equal(t, a.Slot+2, state.CommittedHead.GetRound())
	r := restartedRoot(t, firstReplica(replicas))
	require.NoError(t, recoverTo(t, r, state))
	require.Equal(t, a.Slot+2, r.blockStore().CommittedRound())
}
