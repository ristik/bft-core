package consensus

import (
	"context"
	"sync"
	"testing"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/network"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	testnetwork "github.com/unicitynetwork/bft-core/internal/testutils/network"
)

func TestRecoveryStepWithMovingTarget(t *testing.T) {
	for _, delay := range []int{1, 10} {
		t.Run(map[int]string{1: "one round", 10: "ten rounds"}[delay], func(t *testing.T) {
			c := newAnchorCluster(t)
			c.pastTheFirstSuccessor()
			root := restartedRoot(t, firstReplica(c.replicas))
			defer root.recovery.Clear()
			net := root.net
			requests := 0
			root.net = &recoveryRequestNet{RootNet: net, send: func(req *abdrc.StateRequestMsg, _ []peer.ID) error {
				require.Equal(t, root.recovery.ToRound(), req.Round)
				requests++
				return nil
			}}
			ctx := t.Context()
			// Only certificates arrive. Without the bodies the voter must
			// keep requesting state, even as the goal advances.
			require.NoError(t, root.sendRecoveryRequests(ctx, c.proposals[len(c.proposals)-1].Block.Qc))
			for range 3 {
				state := clone(t, c.state())
				for range delay {
					require.NoError(t, root.sendRecoveryRequests(ctx, c.advance().Block.Qc))
				}
				target := root.recovery.currentTarget()
				floor := root.blockStore().CommittedRound()
				high := root.blockStore().GetHighQc().GetRound()
				before := requests
				require.Error(t, state.CanRecoverToRound(target.qc.GetRound()))
				goal, step := root.recoveryGoal(target, state)
				require.True(t, step)
				require.NoError(t, root.onStateResponse(ctx, state))
				require.Greater(t, root.blockStore().CommittedRound(), floor)
				require.Greater(t, root.blockStore().GetHighQc().GetRound(), high)
				require.Equal(t, goal.GetRound(), root.blockStore().GetHighQc().GetRound())
				require.Equal(t, target.qc.GetRound(), root.recovery.requested)
				require.Equal(t, target, root.recovery.currentTarget())
				require.Equal(t, before+1, requests)
				require.Nil(t, root.pacemaker.GetVoted())
				require.Error(t, root.onStateResponse(ctx, state), "a duplicate cannot advance the commit")
				require.Equal(t, before+1, requests)
			}
			require.ErrorContains(t, root.onProposalMsg(ctx, c.proposals[len(c.proposals)-1]), "triggers recovery")
			require.NoError(t, root.onStateResponse(ctx, clone(t, c.state())))
			require.False(t, root.recovery.InRecovery())
			require.NotNil(t, root.pacemaker.GetVoted())
			require.Equal(t, c.proposals[len(c.proposals)-1].Block.Round, root.pacemaker.GetVoted().VoteInfo.RoundNumber)
		})
	}
}

func TestRecoveryStepRespectsLockAndEpoch(t *testing.T) {
	c := newAnchorCluster(t)
	state := clone(t, c.pastTheFirstSuccessor())
	root := restartedRoot(t, firstReplica(c.replicas))
	defer root.recovery.Clear()
	for range 3 {
		require.ErrorContains(t, root.onProposalMsg(t.Context(), c.advance()), "triggers recovery")
	}
	store := root.blockStore()
	target := root.recovery.currentTarget()
	old := clone(t, state)
	old.Pending[len(old.Pending)-1].Epoch--
	require.ErrorIs(t, root.onStateResponse(t.Context(), old), abdrc.ErrRecoveryEpoch)
	require.NoError(t, root.safety.storage.SetHighestQcRound(target.qc.GetRound(), target.qc.GetRound()+1))
	require.ErrorContains(t, root.onStateResponse(t.Context(), state), "state message not suitable for recovery")
	require.Same(t, store, root.blockStore())
	require.Equal(t, target, root.recovery.currentTarget())
	require.Equal(t, target.qc.GetRound(), mustRound(t, root.safety.storage.GetHighestQcRound))
	require.Nil(t, root.pacemaker.GetVoted())
}

func TestRecoveryStepDoesNotChangeLockRecovery(t *testing.T) {
	c := newAnchorCluster(t)
	state := clone(t, c.pastTheFirstSuccessor())
	root := restartedRoot(t, firstReplica(c.replicas))
	defer root.recovery.Clear()
	qc := c.advance().Block.Qc
	root.recovery.setTarget(recoveryTarget{qc: qc, trigger: qc, lock: true})
	require.ErrorContains(t, root.onStateResponse(t.Context(), state), "state message not suitable for recovery")
	require.Equal(t, c.anchor.Slot, root.blockStore().CommittedRound())
}

func TestRecoveryStepVotesForTheLeaderAfterACompetingProposal(t *testing.T) {
	c := newAnchorCluster(t)
	c.pastTheFirstSuccessor()
	honest := c.advance()
	root := restartedRoot(t, firstReplica(c.replicas))
	defer root.recovery.Clear()
	lie := clone(t, honest)
	for id, replica := range c.replicas {
		if id == root.id || id.String() == honest.Block.Author {
			continue
		}
		lie.Block.Author = id.String()
		require.NoError(t, lie.Sign(replica.manager.safety.signer))
		break
	}
	require.NotEqual(t, honest.Block.Author, lie.Block.Author)
	require.NoError(t, lie.Verify(root.trustBaseStore))
	require.Error(t, root.onProposalMsg(t.Context(), lie))
	require.ErrorContains(t, root.onProposalMsg(t.Context(), honest), "triggers recovery")
	require.NoError(t, root.onStateResponse(t.Context(), clone(t, c.state())))
	require.False(t, root.recovery.InRecovery())
	require.NotNil(t, root.pacemaker.GetVoted())
	require.Equal(t, honest.Block.Round, root.pacemaker.GetVoted().VoteInfo.RoundNumber)
}

func TestRecoveryStepInstallsAHeadWithoutItsChild(t *testing.T) {
	c := newAnchorCluster(t)
	head := clone(t, c.pastTheFirstSuccessor())
	head.Pending = nil
	root := restartedRoot(t, firstReplica(c.replicas))
	defer root.recovery.Clear()
	require.ErrorContains(t, root.onProposalMsg(t.Context(), c.advance()), "triggers recovery")
	require.NoError(t, root.onStateResponse(t.Context(), head))
	require.Equal(t, head.CommittedHead.GetRound(), root.blockStore().CommittedRound())
	require.Equal(t, head.CommittedHead.CommitQc.GetRound(), root.blockStore().GetHighQc().GetRound())
	require.True(t, root.recovery.InRecovery())
	require.Error(t, root.onStateResponse(t.Context(), head))
	require.NoError(t, root.onStateResponse(t.Context(), clone(t, c.state())))
	require.False(t, root.recovery.InRecovery())
	require.NotNil(t, root.pacemaker.GetVoted())
}

func TestRecoveryStepKeepsTheNewerWaitingAnswer(t *testing.T) {
	c := newAnchorCluster(t)
	older := clone(t, c.pastTheFirstSuccessor())
	root := restartedRoot(t, firstReplica(c.replicas))
	defer root.recovery.Clear()
	require.ErrorContains(t, root.onProposalMsg(t.Context(), c.advance()), "triggers recovery")
	r := root.recovery
	r.active = &recoveryAnswer{state: older, rank: older.CommittedHead.CommitQc.GetRound()}
	newer := &recoveryAnswer{state: clone(t, c.state()), done: make(chan error, 1)}
	require.NoError(t, root.acceptAnswer(t.Context(), newer))
	require.Same(t, newer, r.waiting)
	require.NoError(t, root.finishFetch(t.Context(), nil))
	require.True(t, r.InRecovery())
	require.Nil(t, root.pacemaker.GetVoted())
	select {
	case err := <-r.results():
		require.NoError(t, root.finishFetch(t.Context(), err))
	default:
		t.Fatal("the newer answer was lost")
	}
	require.False(t, r.InRecovery())
	require.NotNil(t, root.pacemaker.GetVoted())
}

func TestRecoveryStepRepeatsTheRecordedTimeoutAfterRestart(t *testing.T) {
	replicas, anchor, _ := newAnchorReplicasWith(t, anchorOptions{splitDB: true}, 4)
	c := startAnchorCluster(t, replicas, anchor)
	ctx, cancel := context.WithCancel(t.Context())
	var senders sync.WaitGroup
	defer func() { cancel(); senders.Wait() }()
	for _, r := range replicas {
		senders.Go(func() { _ = r.manager.sendCertificates(ctx) })
	}
	source := firstReplica(replicas)
	path := lockImage(t, source.dbPath)
	root, db := startFrom(t, source, path, nil)
	defer root.recovery.Clear()
	require.NoError(t, restoreOnly(t, root))
	require.NoError(t, root.startContext(ctx))
	c.pastTheFirstSuccessor()
	// Withhold the proposals to keep recovery open through the timeout.
	require.NoError(t, root.sendRecoveryRequests(ctx, c.advance().Block.Qc))
	for range 8 {
		state := clone(t, c.state())
		for range 3 {
			require.NoError(t, root.sendRecoveryRequests(ctx, c.advance().Block.Qc))
		}
		before := root.blockStore().CommittedRound()
		require.NoError(t, root.onStateResponse(ctx, state))
		require.Greater(t, root.blockStore().CommittedRound(), before)
		require.True(t, root.recovery.InRecovery())
		require.Nil(t, root.pacemaker.GetVoted())
	}
	root.onLocalTimeout(ctx)
	require.True(t, root.recovery.InRecovery())
	timeout := root.pacemaker.GetTimeoutVote()
	require.NotNil(t, timeout)
	round := timeout.Timeout.Round
	last, err := db.ReadLastVote()
	require.NoError(t, err)
	recorded := revBytes(t, last)
	require.Equal(t, revBytes(t, timeout), recorded)
	root.pacemaker.Stop()
	require.NoError(t, db.Close())

	restarted, reopened := startFrom(t, source, path, nil)
	require.NoError(t, restoreOnly(t, restarted))
	require.NoError(t, restarted.startContext(ctx))
	require.Equal(t, round, restarted.pacemaker.GetCurrentRound())
	restarted.onLocalTimeout(ctx)
	sent := restarted.net.(*testnetwork.MockNet).SentMessages(network.ProtocolRootTimeout)
	require.NotEmpty(t, sent)
	require.Equal(t, recorded, revBytes(t, sent[0].Message))
	again, err := reopened.ReadLastVote()
	require.NoError(t, err)
	require.Equal(t, recorded, revBytes(t, again))
}
