package consensus

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/core/network"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/internal/testutils/q3fixture"
)

// #1511, joint acceptance: two honest holders of the same handoff, one with the certificate of H's own commit and one with a certificate
// from a later block of the empty suffix, after three weeks without progress. In revision 4 the suffix keeps H's state and time, so both
// packages install the same anchor. The successor then votes alike on its first block, whichever package each root installed: the
// next leader forms the first successor QC from the votes of both kinds of root.
func TestHoldersOfDifferentCheckpointRoundsInstallTheSameAnchorAndFormTheFirstQC(t *testing.T) {
	ctx := context.Background()
	const pause = 21 * 24 * 3600
	c := newQ3Cluster(t, q3fixture.Options{Derived: true, Age: pause})
	early := c.f
	later := early.SealedLater(t, 6)
	require.NotEqual(t, early.Snapshot.Block.Round, later.Snapshot.Block.Round)
	require.Equal(t, early.Snapshot.Block.Timestamp, later.Snapshot.Block.Timestamp, "the suffix keeps H's time")
	require.NotEqual(t, early.EnvelopeBytes, later.EnvelopeBytes)
	for _, r := range c.replicas[2:] {
		r.f = later
	}
	anchor := c.activateAll()
	for i, r := range c.replicas {
		require.Equal(t, anchor, r.manager.blockStore().RootAnchor())
		staged, ok, err := r.rt.StagedBundleAt(ctx, 2)
		require.NoError(t, err)
		require.True(t, ok)
		want := early.Snapshot.Block.Round
		if i >= 2 {
			want = later.Snapshot.Block.Round
		}
		require.Equal(t, want, staged.Snapshot.Block.Round, "each root installed from its own package")
	}

	lead, err := c.replicas[0].manager.leaderSelector.GetLeaderForRound(anchor.Slot + 1)
	require.NoError(t, err)
	leader := c.byID(lead)
	leader.manager.processNewRoundEvent(ctx)
	proposal := leader.net.WaitRootProposal(t)
	require.Equal(t, anchor, proposal.Block.Anchor)
	require.EqualValues(t, anchor.Slot+1, proposal.Block.Round, "the first vote floor is the anchor's slot on every root")
	var first *abdrc.VoteMsg
	for _, r := range c.replicas {
		require.NoError(t, r.manager.onProposalMsg(ctx, proposal))
		votes := r.net.SentMessages(network.ProtocolRootVote)
		require.Len(t, votes, 1, "every root votes on the first block of the new epoch")
		vote := votes[0].Message.(*abdrc.VoteMsg)
		if first == nil {
			first = vote
			continue
		}
		require.Equal(t, first.VoteInfo, vote.VoteInfo, "the same vote, whichever package the root installed")
		require.Equal(t, first.LedgerCommitInfo, vote.LedgerCommitInfo)
	}

	next, err := c.replicas[0].manager.leaderSelector.GetLeaderForRound(anchor.Slot + 2)
	require.NoError(t, err)
	nextLeader := c.byID(next)
	nextLeader.manager.pacemaker.setState(ctx, pmsRoundMatured)
	for _, r := range c.replicas {
		if nextLeader.manager.pacemaker.GetCurrentRound() > anchor.Slot+1 {
			break
		}
		require.NoError(t, nextLeader.manager.onVoteMsg(ctx, r.net.SentMessages(network.ProtocolRootVote)[0].Message.(*abdrc.VoteMsg)))
	}
	require.Greater(t, nextLeader.manager.pacemaker.GetCurrentRound(), anchor.Slot+1, "the votes formed the first successor QC")
	second := nextLeader.net.WaitRootProposal(t)
	require.EqualValues(t, anchor.Slot+2, second.Block.Round)
	require.EqualValues(t, anchor.Slot+1, second.Block.Qc.VoteInfo.RoundNumber)
}
