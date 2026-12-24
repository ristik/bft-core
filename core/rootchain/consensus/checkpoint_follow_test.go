package consensus

import (
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/core/network"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-core/core/rootchain/testutils"
	"github.com/unicitynetwork/bft-core/internal/testutils/q3fixture"
)

func TestCheckpointFollowerCatchesUpAndReopensWithoutSigning(t *testing.T) {
	ctx := t.Context()
	c := newQ3Cluster(t, q3fixture.Options{Checkpoint: true})
	anchor := c.activateAll()
	entry, err := c.heavy().manager.utbStore.Entry(2)
	require.NoError(t, err)
	entryID, err := entry.EntryID()
	require.NoError(t, err)

	follower := newQ3Replica(t, c.f, testutils.NewTestNode(t))
	follower.noCheckpoint, follower.durable, follower.checkpointEntry = true, true, entryID
	follower.mustOpen(true)
	t.Cleanup(follower.close)
	follower.activate()
	require.Equal(t, anchor, follower.manager.epochAnchor)
	checkHead := func(from *q3Replica) {
		t.Helper()
		want, err := from.manager.GetState()
		require.NoError(t, err)
		actual, err := follower.manager.GetState()
		require.NoError(t, err)
		require.Equal(t, want.CommittedHead.GetRound(), actual.CommittedHead.GetRound())
		require.Equal(t, want.CommittedHead.Control.Digest(), actual.CommittedHead.Control.Digest())
		if want.CommittedHead.CommitQc != nil {
			require.Equal(t, want.CommittedHead.CommitQc.LedgerCommitInfo.Hash, actual.CommittedHead.CommitQc.LedgerCommitInfo.Hash)
		}
	}
	checkHead(c.heavy())

	c.firstProposal(anchor.Slot)
	proposals := []*abdrc.ProposalMsg{c.proposal}
	var responder *q3Replica
	var state *abdrc.StateMsg
	for range 8 {
		leader, err := c.heavy().manager.leaderSelector.GetLeaderForRound(proposals[len(proposals)-1].Block.Round)
		require.NoError(t, err)
		responder = c.byID(leader)
		state, err = responder.manager.GetState()
		require.NoError(t, err)
		if state.CommittedHead.Anchor == nil && state.CommittedHead.Block.Anchor == nil {
			break
		}
		c.advance(&proposals)
	}
	require.Nil(t, state.CommittedHead.Block.Anchor, "the voters committed past the epoch anchor")
	now := time.Now()
	m := follower.manager
	m.states.ask([]peer.ID{responder.id()}, now)
	targeted, err := m.beginPolledRecovery(state, messageOrigin{from: responder.id()}, now)
	require.NoError(t, err)
	require.False(t, targeted, "an unauthenticated reply supplies no recovery trigger")

	// the certificate alone makes a follower without the blocks ask for the state
	require.NoError(t, responder.manager.onCommitCertReq(ctx, &abdrc.CommitCertRequestMsg{NodeId: follower.id().String()}))
	cert := responder.net.SentMessages(network.ProtocolRootCommitCertResp)[0].Message.(*abdrc.CommitCertMsg)
	require.Equal(t, state.CommittedHead.CommitQc, cert.CommitQc)
	follower.net.ResetSentMessages(network.ProtocolRootStateReq)
	m.states.answered(responder.id())
	m.follow.requested, m.follow.until = responder.id(), now.Add(time.Second)
	require.NoError(t, m.onCommitCert(ctx, cert, messageOrigin{from: responder.id(), known: true}, now))
	require.False(t, m.recovery.InRecovery())
	asked := follower.net.SentMessages(network.ProtocolRootStateReq)
	require.Len(t, asked, 1)
	require.Equal(t, responder.id(), asked[0].ID)
	require.True(t, m.AwaitsState(responder.id()))
	m.states.answered(responder.id())
	require.False(t, m.AwaitsState(responder.id()))
	targeted, err = m.beginPolledRecovery(state, messageOrigin{from: responder.id(), known: true}, now)
	require.NoError(t, err)
	require.False(t, targeted, "a state this root did not ask for")
	m.states.ask([]peer.ID{responder.id()}, now)

	bad := *state
	head := *state.CommittedHead
	qc := *head.CommitQc
	qc.Signatures = nil
	head.CommitQc = &qc
	bad.CommittedHead = &head
	origin := messageOrigin{from: responder.id(), known: true}
	targeted, err = m.beginPolledRecovery(&bad, origin, now)
	require.ErrorContains(t, err, "verify polled peer QC")
	require.False(t, targeted)
	checkHeadAtAnchor := func() {
		t.Helper()
		epoch, round := m.blockStore().CommittedPosition()
		require.Equal(t, anchor.Epoch, epoch)
		require.Equal(t, anchor.Slot, round)
	}
	checkHeadAtAnchor()

	m.states.ask([]peer.ID{responder.id()}, now)
	targeted, err = m.beginPolledRecovery(state, origin, now)
	require.NoError(t, err)
	require.True(t, targeted)
	require.NoError(t, m.onStateResponse(ctx, state))
	require.False(t, m.recovery.InRecovery())
	checkHead(responder)
	st := m.CheckpointStatus()
	require.NotNil(t, st.PeerQC)
	require.Equal(t, "disabled (checkpoint start)", st.Signing)
	// The peer's commit QC carried the follower over blocks it never executed: the round is progress, the contiguous round is not, and the
	// jump is counted rather than reported as verified replay.
	require.Less(t, st.ContiguousRound, st.Round)
	require.Equal(t, anchor.Slot, st.ContiguousRound)
	require.EqualValues(t, 1, st.RecoveryJumps)
	require.Empty(t, follower.net.SentMessages(network.ProtocolRootVote))
	require.Empty(t, follower.net.SentMessages(network.ProtocolRootProposal))
	require.Empty(t, follower.net.SentMessages(network.ProtocolRootTimeout))

	follower.close()
	follower.mustOpen(true)
	require.NoError(t, follower.rt.Recover(ctx))
	checkHead(responder)
	// The gap the follower took is durable: the reopened store reports the same contiguous round rather than defaulting to the head it installed,
	// and later progress, adjacent or not, does not move it.
	reopened := follower.manager.CheckpointStatus()
	require.Equal(t, anchor.Slot, reopened.ContiguousRound)
	require.EqualValues(t, 1, reopened.RecoveryJumps)
	require.ErrorIs(t, follower.manager.safety.Sign(2, &signStub{}), ErrCheckpointSigningDisabled)
}

// The export's range is checked before the store is asked: a set that reaches past what this root committed is not shortened, it is refused.
func TestReplayExportRangeStopsAtTheCommittedPosition(t *testing.T) {
	require.NoError(t, replayExportRange(1, 1, 2, 449, 2, 449))
	require.NoError(t, replayExportRange(1, 1, 2, 449, 3, 1), "a set may end inside the committed epoch")
	require.ErrorIs(t, replayExportRange(1, 1, 2, 450, 2, 449), storage.ErrObservationHistory, "past the committed round")
	require.ErrorIs(t, replayExportRange(1, 1, 3, 1, 2, 449), storage.ErrObservationHistory, "past the committed epoch")
	require.ErrorIs(t, replayExportRange(0, 1, 2, 449, 2, 449), storage.ErrObservationHistory, "an unnamed first epoch")
	require.ErrorIs(t, replayExportRange(1, 1, 0, 0, 2, 449), storage.ErrObservationHistory, "an unnamed last epoch")
}
