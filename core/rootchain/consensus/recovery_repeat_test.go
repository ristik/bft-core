package consensus

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
)

// A root recovers, commits the next block live, then misses one certified block. The peer that answers has committed exactly as far.
func TestRev2EqualHeadAfterEarlierRecovery(t *testing.T) {
	c := newAnchorCluster(t)
	ctx := t.Context()
	c.advance()
	c.advance()
	c.advance()
	first := clone(t, c.state())
	last := c.proposals[len(c.proposals)-1] // round n carries the certificate of n-1
	n := last.Block.Round
	require.Equal(t, n-2, first.CommittedHead.GetRound())
	m := restartedRoot(t, firstReplica(c.replicas))
	defer m.recovery.Clear()
	require.NoError(t, m.sendRecoveryRequests(ctx, last.Block.Qc))
	require.NoError(t, m.onStateResponse(ctx, first))
	require.Equal(t, n-2, m.blockStore().CommittedRound())
	require.NoError(t, m.onProposalMsg(ctx, last))

	next := c.advance() // n+1, carries the certificate of n
	require.NoError(t, m.processQC(ctx, next.Block.Qc))
	require.Equal(t, n-1, m.blockStore().CommittedRound())
	head := revState(t, m).CommittedHead
	require.Equal(t, revBytes(t, last.Block.Qc), revBytes(t, head.Qc))
	require.Equal(t, revBytes(t, next.Block.Qc), revBytes(t, head.CommitQc))

	// the root misses n+1; a peer executed it and has committed n-1 as well
	after := c.advance() // n+2, carries the certificate of n+1; its author alone has committed n
	var reply *abdrc.StateMsg
	for _, r := range c.replicas {
		if r.manager.blockStore().CommittedRound() == n-1 {
			reply = clone(t, revState(t, r.manager))
		}
	}
	require.NotNil(t, reply)
	require.ErrorContains(t, m.onProposalMsg(ctx, after), "triggers recovery")
	require.NoError(t, m.onStateResponse(ctx, reply))
	require.Equal(t, n+1, m.blockStore().GetHighQc().GetRound())
	require.Equal(t, n, m.blockStore().CommittedRound())
	require.NoError(t, m.processQC(ctx, c.advance().Block.Qc))
	require.Equal(t, n+1, m.blockStore().CommittedRound())
	require.NotNil(t, revState(t, m).CommittedHead.Qc)
}

// A reply to a request for the committed round need not include its
// certified child. Keep the local body as well as the head's commit QC.
func TestRootCatchupHeadOnlyKeepsCertifiedChild(t *testing.T) {
	c := newAnchorCluster(t)
	c.advance()
	c.advance()
	last := c.advance()
	state := clone(t, c.state())
	m := restartedRoot(t, firstReplica(c.replicas))
	defer m.recovery.Clear()
	ctx := t.Context()
	require.NoError(t, m.sendRecoveryRequests(ctx, last.Block.Qc))
	require.NoError(t, m.onStateResponse(ctx, state))
	state.Pending = nil
	require.NoError(t, m.sendRecoveryRequests(ctx, state.CommittedHead.Qc))
	require.True(t, m.recovery.InRecovery())
	require.NoError(t, m.onStateResponse(ctx, state))
	child, err := m.blockStore().Block(last.Block.Qc.GetRound())
	require.NoError(t, err)
	require.Equal(t, revBytes(t, last.Block.Qc), revBytes(t, child.Qc))
	require.NoError(t, m.onProposalMsg(ctx, last))
	require.NoError(t, m.processQC(ctx, c.advance().Block.Qc))
	require.Equal(t, child.GetRound(), m.blockStore().CommittedRound())
}
