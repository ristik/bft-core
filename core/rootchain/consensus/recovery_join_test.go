package consensus

import (
	"context"
	"crypto/sha256"
	"fmt"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/network"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	testnetwork "github.com/unicitynetwork/bft-core/internal/testutils/network"
	"github.com/unicitynetwork/bft-core/internal/testutils/q3fixture"
)

func deliverDelayed(t *testing.T, root *ConsensusManager, state *abdrc.StateMsg) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	r := root.recovery
	require.NoError(t, root.acceptAnswer(ctx, &recoveryAnswer{state: state, done: make(chan error, 1)}))
	for r.active != nil {
		require.Nil(t, r.tick(), "a join must not request another whole state")
		select {
		case err := <-r.results():
			require.NoError(t, root.finishFetch(ctx, err))
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
}

func requireCurrentVote(t *testing.T, root *ConsensusManager, p *abdrc.ProposalMsg) {
	t.Helper()
	require.False(t, root.recovery.InRecovery())
	require.Empty(t, root.recovery.proposals)
	require.Nil(t, root.recovery.tick())
	votes := root.net.(*testnetwork.MockNet).SentMessages(network.ProtocolRootVote)
	require.Len(t, votes, 1)
	vote := votes[0].Message.(*abdrc.VoteMsg)
	require.Equal(t, p.Block.Round, vote.VoteInfo.RoundNumber)
	require.Equal(t, root.CurrentRound(), vote.VoteInfo.RoundNumber)
	require.Equal(t, p.Block.Epoch, vote.VoteInfo.Epoch)
	require.Equal(t, vote.VoteInfo.RoundNumber, mustRound(t, root.safety.storage.GetHighestVotedRound))
	// A repeated proposal may retransmit the stored decision under scheme 2.
	if err := root.onProposalMsg(t.Context(), p); err != nil {
		require.ErrorIs(t, err, ErrAlreadyVotedForRound)
	}
	for _, sent := range root.net.(*testnetwork.MockNet).SentMessages(network.ProtocolRootVote) {
		require.Equal(t, revBytes(t, vote), revBytes(t, sent.Message))
	}
}

func TestRecoveryJoinDelayed(t *testing.T) {
	for _, delay := range []int{3, 10} {
		t.Run(fmt.Sprint(delay), func(t *testing.T) {
			c := newAnchorCluster(t)
			state := clone(t, c.pastTheFirstSuccessor())
			root := restartedRoot(t, firstReplica(c.replicas))
			defer root.recovery.Clear()
			require.ErrorContains(t, root.onProposalMsg(t.Context(), c.proposals[len(c.proposals)-1]), "triggers recovery")
			for range delay {
				require.ErrorContains(t, root.onProposalMsg(t.Context(), c.advance()), "triggers recovery")
			}
			deliverDelayed(t, root, state)
			requireCurrentVote(t, root, c.proposals[len(c.proposals)-1])
		})
	}
}

func TestRecoveryJoinAcrossActivation(t *testing.T) {
	for _, delay := range []int{3, 10} {
		t.Run(fmt.Sprint(delay), func(t *testing.T) {
			c := newQ3Cluster(t, q3fixture.Options{Assignment: true})
			anchor := c.activateAll()
			c.firstProposal(anchor.Slot)
			proposals := []*abdrc.ProposalMsg{c.proposal}
			for range 5 {
				c.advance(&proposals)
			}
			last := proposals[len(proposals)-1]
			id, err := peer.Decode(last.Block.Author)
			require.NoError(t, err)
			state, err := c.byID(id).manager.blockStore().GetState()
			require.NoError(t, err)
			state = clone(t, state)
			r := newQ3Replica(t, c.f, c.f.NewNodes[3])
			r.mustOpen(true)
			t.Cleanup(r.close)
			r.activate()
			r.restart()
			root := r.manager
			defer root.recovery.Clear()
			root.net.(*testnetwork.MockNet).ResetSentMessages(network.ProtocolRootVote)
			require.ErrorContains(t, root.onProposalMsg(t.Context(), last), "triggers recovery")
			for range delay {
				c.advance(&proposals)
				require.ErrorContains(t, root.onProposalMsg(t.Context(), proposals[len(proposals)-1]), "triggers recovery")
			}
			deliverDelayed(t, root, state)
			requireCurrentVote(t, root, proposals[len(proposals)-1])
			voted := root.CurrentRound()
			r.restart()
			require.Empty(t, r.manager.recovery.proposals)
			require.Equal(t, voted, mustRound(t, r.manager.safety.storage.GetHighestVotedRound))
		})
	}
}

func TestRecoveryJoinKeepsProposalsBeyondAGap(t *testing.T) {
	for _, delay := range []int{3, 10} {
		t.Run(fmt.Sprint(delay), func(t *testing.T) { joinAcrossGap(t, delay) })
	}
}

func joinAcrossGap(t *testing.T, delay int) {
	t.Helper()
	c := newAnchorCluster(t)
	state := clone(t, c.pastTheFirstSuccessor())
	root := restartedRoot(t, firstReplica(c.replicas))
	defer root.recovery.Clear()
	require.ErrorContains(t, root.onProposalMsg(t.Context(), c.proposals[len(c.proposals)-1]), "triggers recovery")
	require.ErrorContains(t, root.onProposalMsg(t.Context(), c.advance()), "triggers recovery")
	gap := c.advance()
	for range delay - 2 {
		require.ErrorContains(t, root.onProposalMsg(t.Context(), c.advance()), "triggers recovery")
	}
	next := clone(t, c.state())
	for range delay {
		require.ErrorContains(t, root.onProposalMsg(t.Context(), c.advance()), "triggers recovery")
	}
	deliverDelayed(t, root, state)
	require.True(t, root.recovery.InRecovery())
	require.NotNil(t, root.recovery.tick())
	require.Nil(t, root.pacemaker.GetVoted())
	require.Equal(t, gap.Block.Round+1, root.recovery.proposals[0].Block.Round)
	deliverDelayed(t, root, next)
	requireCurrentVote(t, root, c.proposals[len(c.proposals)-1])
}

func TestRecoveryJoinAuthorShare(t *testing.T) {
	r := &recoveryState{}
	add := func(author string, round uint64) {
		t.Helper()
		p := &abdrc.ProposalMsg{Block: &drctypes.BlockData{Round: round, Author: author, Payload: &drctypes.Payload{}}}
		require.NoError(t, r.buffer(p, proposalBytes/256))
	}
	add("other", 1)
	for i := uint64(1); i <= proposalWindow; i++ {
		add("first", i)
	}
	require.Equal(t, "other", r.proposals[0].Block.Author)
	require.Greater(t, r.proposals[1].Block.Round, uint64(1))
	total := 0
	for _, p := range r.proposals[1:] {
		total += p.size
	}
	require.LessOrEqual(t, total, 256)
	large := &abdrc.ProposalMsg{Block: &drctypes.BlockData{Round: 33, Author: "first", Payload: &drctypes.Payload{}}, Signature: make([]byte, 256)}
	require.ErrorContains(t, r.buffer(large, proposalBytes/256), "exceeds author share")
	require.Equal(t, "other", r.proposals[0].Block.Author)
	add("first", proposalWindow+1)
	require.Greater(t, r.proposals[0].Block.Round, uint64(1))
}

func TestRecoveryJoinFetchesOnlyTheLeader(t *testing.T) {
	c := newAnchorCluster(t)
	state := clone(t, c.pastTheFirstSuccessor())
	root := restartedRoot(t, firstReplica(c.replicas))
	defer root.recovery.Clear()
	require.ErrorContains(t, root.onProposalMsg(t.Context(), c.proposals[len(c.proposals)-1]), "triggers recovery")
	honest := clone(t, c.advance())
	lie := clone(t, honest)
	other := firstReplica(c.replicas)
	for _, r := range c.replicas {
		if r.manager.id.String() != honest.Block.Author && r.manager.id != root.id {
			other = r
			break
		}
	}
	lie.Block.Author = other.manager.id.String()
	missing := sha256.Sum256([]byte("other"))
	lie.Block.Payload.PosControls = []drctypes.PosControl{validControl(lie.Block, missing)}
	require.NoError(t, lie.Sign(other.manager.safety.signer))
	// Defer the leader lookup until the parent is present.
	root.leaderSelector = struct{ Leader }{root.leaderSelector}
	require.ErrorContains(t, root.onProposalMsg(t.Context(), lie), "triggers recovery")
	require.ErrorContains(t, root.onProposalMsg(t.Context(), honest), "triggers recovery")
	require.Len(t, root.recovery.proposals, 3)
	asked := make(chan [32]byte, 2)
	root.witnesses = func(_ context.Context, h [32]byte, _ []peer.ID, _ int) ([]byte, error) {
		asked <- h
		return nil, fmt.Errorf("unavailable")
	}
	deliverDelayed(t, root, state)
	require.Empty(t, asked)
	requireCurrentVote(t, root, honest)
}

func TestRecoveryJoinAfterCertificate(t *testing.T) {
	c := newAnchorCluster(t)
	state := clone(t, c.pastTheFirstSuccessor())
	root := restartedRoot(t, firstReplica(c.replicas))
	defer root.recovery.Clear()
	first := c.proposals[len(c.proposals)-1]
	middle, last := c.advance(), c.advance()
	require.NoError(t, root.sendRecoveryRequests(t.Context(), last.Block.Qc))
	for _, p := range []*abdrc.ProposalMsg{last, first, middle, middle} {
		require.ErrorContains(t, root.onProposalMsg(t.Context(), p), "triggers recovery")
	}
	require.Len(t, root.recovery.proposals, 3)
	deliverDelayed(t, root, state)
	requireCurrentVote(t, root, last)
}

func TestRecoveryJoinWitnessFailure(t *testing.T) {
	for _, historical := range []bool{false, true} {
		t.Run(fmt.Sprint(historical), func(t *testing.T) {
			c := newAnchorCluster(t)
			state := clone(t, c.pastTheFirstSuccessor())
			root := restartedRoot(t, firstReplica(c.replicas))
			defer root.recovery.Clear()
			p := clone(t, c.proposals[len(c.proposals)-1])
			hash := sha256.Sum256([]byte("unavailable"))
			p.Block.Payload.PosControls = []drctypes.PosControl{validControl(p.Block, hash)}
			id, err := peer.Decode(p.Block.Author)
			require.NoError(t, err)
			require.NoError(t, p.Sign(c.replicas[id].manager.safety.signer))
			require.ErrorContains(t, root.onProposalMsg(t.Context(), p), "triggers recovery")
			if historical {
				require.ErrorContains(t, root.onProposalMsg(t.Context(), c.advance()), "triggers recovery")
			}
			asked := make(chan [32]byte, 1)
			root.witnesses = func(_ context.Context, h [32]byte, _ []peer.ID, _ int) ([]byte, error) {
				asked <- h
				return nil, fmt.Errorf("unavailable")
			}
			a := &recoveryAnswer{state: state, done: make(chan error, 1)}
			require.NoError(t, root.acceptAnswer(t.Context(), a))
			select {
			case err = <-root.recovery.results():
			case <-time.After(5 * time.Second):
				t.Fatal("missing fetch result")
			}
			select {
			case got := <-asked:
				require.Equal(t, hash, got)
			default:
				t.Fatal("the leader's witness was not requested")
			}
			err = root.finishFetch(t.Context(), err)
			require.Nil(t, root.pacemaker.GetVoted())
			require.Equal(t, historical, root.recovery.InRecovery())
			if historical {
				require.NoError(t, err)
				require.NotNil(t, root.recovery.tick())
			} else {
				require.Error(t, err)
				require.False(t, root.recovery.InRecovery())
			}
		})
	}
}

func TestRecoveryJoinDiscardsCanceledWork(t *testing.T) {
	c := newAnchorCluster(t)
	state := clone(t, c.pastTheFirstSuccessor())
	root := restartedRoot(t, firstReplica(c.replicas))
	defer root.recovery.Clear()
	p := c.proposals[len(c.proposals)-1]
	require.ErrorContains(t, root.onProposalMsg(t.Context(), p), "triggers recovery")
	require.NoError(t, root.acceptAnswer(t.Context(), &recoveryAnswer{state: state, done: make(chan error, 1)}))
	old := root.recovery.results()
	require.NotNil(t, old)
	root.resetVolatile()
	require.Nil(t, root.recovery.results())
	require.Empty(t, root.recovery.proposals)
	require.NoError(t, root.sendRecoveryRequests(t.Context(), c.advance().Block.Qc))
	require.Nil(t, root.recovery.results())
	require.NotNil(t, root.recovery.tick())
	select {
	case err := <-old:
		require.NoError(t, err)
	default:
		t.Fatal("the queued step was lost")
	}
	require.Nil(t, root.pacemaker.GetVoted())
}
