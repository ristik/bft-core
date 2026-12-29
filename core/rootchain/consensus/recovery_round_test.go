package consensus

import (
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/core/network"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/internal/testutils/q3fixture"
)

// roundCollector is a running root that collects the votes for the last proposal and is the leader of the round after it by the table.
type roundCollector struct {
	*ConsensusManager
	replica *q3Replica
	last    *abdrc.ProposalMsg
	votes   []*abdrc.VoteMsg // a quorum, for last
	state   *abdrc.StateMsg  // of another root, with the block of last
	stale   []*abdrc.VoteMsg // for the proposal before last
}

func newRoundCollector(t *testing.T) *roundCollector {
	c := newQ3Cluster(t, q3fixture.Options{Assignment: true, Weights: []uint64{1, 1, 1, 1}})
	c.firstProposal(c.activateAll().Slot)
	proposals := []*abdrc.ProposalMsg{c.proposal}
	for range 4 {
		c.advance(&proposals)
	}
	r := &roundCollector{last: proposals[len(proposals)-1]}
	for _, v := range c.replicas {
		r.stale = append(r.stale, c.voteOf(v))
		v.net.ResetSentMessages(network.ProtocolRootVote)
		require.NoError(t, v.manager.onProposalMsg(t.Context(), r.last))
		r.votes = append(r.votes, c.voteOf(v))
	}
	r.votes, r.stale = r.votes[:3], r.stale[:3]
	r.replica = c.byID(c.replicas[0].net.SentMessages(network.ProtocolRootVote)[0].ID)
	r.ConsensusManager = r.replica.manager
	r.pacemaker.Stop()
	for _, v := range c.replicas {
		if v != r.replica {
			state, err := v.manager.blockStore().GetState()
			require.NoError(t, err)
			r.state = clone(t, state)
		}
	}
	require.Equal(t, r.last.Block.Round, r.pacemaker.GetCurrentRound())
	r.replica.net.ResetSentMessages(network.ProtocolRootProposal)
	return r
}

func (r *roundCollector) proposals() []uint64 {
	var rounds []uint64
	for _, m := range r.replica.net.SentMessages(network.ProtocolRootProposal) {
		rounds = append(rounds, m.Message.(*abdrc.ProposalMsg).Block.Round)
	}
	return slices.Compact(rounds) // one goes to every root
}

// collect registers the votes; the round is too young for a proposal.
func (r *roundCollector) collect(t *testing.T) *drctypes.QuorumCert {
	for _, v := range r.votes {
		_, _, err := r.pacemaker.RegisterVote(v, r.voteQuorumInfo())
		require.NoError(t, err)
	}
	qc := r.pacemaker.RoundQC()
	require.NotNil(t, qc)
	return qc
}

// The certificate of a round comes late, when this root has left the round after it by a timeout. This root was the leader of that round.
func TestRecoveryStaysInALaterRound(t *testing.T) {
	r := newRoundCollector(t)
	qc := r.collect(t)
	leader, err := r.proposalLeader(qc.GetRound()+1, qc)
	require.NoError(t, err)
	require.Equal(t, r.id, leader)
	tc := &drctypes.TimeoutCert{Timeout: drctypes.NewTimeout(qc.GetRound()+1, qc.VoteInfo.Epoch, r.last.Block.Qc)}
	require.True(t, r.pacemaker.AdvanceRoundTC(t.Context(), tc))
	r.pacemaker.Stop()

	r.recovery.setTarget(recoveryTarget{qc: qc, trigger: qc})
	require.NoError(t, r.onStateResponse(t.Context(), r.state))
	require.False(t, r.recovery.InRecovery())
	require.Equal(t, qc.GetRound(), r.blockStore().GetHighQc().GetRound())
	require.Equal(t, qc.GetCommitRound(), r.blockStore().CommittedRound())
	require.Equal(t, tc.GetRound()+1, r.pacemaker.GetCurrentRound())
	require.Same(t, tc, r.pacemaker.LastRoundTC())
	require.Empty(t, r.proposals())
}

// A collector has a quorum of votes and waits until the round is old enough. A recovery in between does not cost it the certificate or its turn.
// The replay ends below the block of the round, so the root asks for that block before it proposes.
func TestRecoveryKeepsTheCertificateOfTheRound(t *testing.T) {
	r := newRoundCollector(t)
	qc := r.collect(t)
	target := r.last.Block.Qc
	r.recovery.setTarget(recoveryTarget{qc: target, trigger: target})
	require.NoError(t, r.onStateResponse(t.Context(), r.state))
	require.False(t, r.recovery.InRecovery())
	require.Equal(t, r.last.Block.Round, r.pacemaker.GetCurrentRound())
	require.Same(t, qc, r.pacemaker.RoundQC())
	require.Empty(t, r.proposals())

	r.handlePacemakerEvent(t.Context(), pmsRoundMatured)
	require.Same(t, qc, r.recovery.currentTarget().qc)
	require.Empty(t, r.proposals())
	require.NoError(t, r.onStateResponse(t.Context(), r.state))
	r.pacemaker.Stop()
	require.Equal(t, qc.GetRound(), r.blockStore().GetHighQc().GetRound())
	require.Equal(t, []uint64{qc.GetRound() + 1}, r.proposals())
}

// A recovery to a newer certificate moves the root on. What it has collected in the round it leaves is gone.
func TestRecoveryLeavesAnOlderRound(t *testing.T) {
	r := newRoundCollector(t)
	qc := r.collect(t)
	old := r.stale[0].VoteInfo.RoundNumber
	require.Equal(t, r.last.Block.Round-1, old)
	r.pacemaker.Reset(t.Context(), old-1, nil, nil)
	r.pacemaker.Stop()
	for _, v := range r.stale {
		_, _, err := r.pacemaker.RegisterVote(v, r.voteQuorumInfo())
		require.NoError(t, err)
		r.voteBuffer[v.Author] = v
	}
	require.NotNil(t, r.pacemaker.RoundQC())

	r.recovery.setTarget(recoveryTarget{qc: qc, trigger: qc})
	require.NoError(t, r.onStateResponse(t.Context(), r.state))
	r.pacemaker.Stop()
	require.False(t, r.recovery.InRecovery())
	require.Equal(t, qc.GetRound(), r.blockStore().GetHighQc().GetRound())
	require.Equal(t, qc.GetRound()+1, r.pacemaker.GetCurrentRound())
	require.Nil(t, r.pacemaker.RoundQC())
	require.Empty(t, r.voteBuffer)
	require.Equal(t, []uint64{qc.GetRound() + 1}, r.proposals())
}

// Every round that a state transfer starts takes its lengths from the store that has the certificate before it, not from the store that is
// replaced afterwards. The highest certificate can be the one that brings a new timing record into force.
func TestRoundAfterAStateTransferTakesItsLengthsFromTheNewStore(t *testing.T) {
	r := newRoundCollector(t)
	qc := r.collect(t)
	r.pacemaker.Reset(t.Context(), r.stale[0].VoteInfo.RoundNumber-1, nil, nil)
	r.pacemaker.Stop()
	before := r.blockStore()
	require.Less(t, before.GetHighQc().GetRound(), qc.GetRound())

	var starts []uint64 // the round of the certificate that the lengths are read after
	r.pacemaker.roundLengths = func() (time.Duration, time.Duration) {
		store := r.pacingStore()
		require.NotSame(t, before, store)
		starts = append(starts, store.GetHighQc().GetRound())
		require.Equal(t, r.pacemaker.GetCurrentRound(), starts[len(starts)-1]+1)
		return r.roundLengths()
	}
	r.recovery.setTarget(recoveryTarget{qc: qc, trigger: qc})
	require.NoError(t, r.onStateResponse(t.Context(), r.state))
	r.pacemaker.Stop()
	require.Equal(t, qc.GetRound(), starts[len(starts)-1])
	require.NotSame(t, before, r.blockStore())
	require.Same(t, r.blockStore(), r.pacingStore())
}
