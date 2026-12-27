package consensus

import (
	"errors"
	"maps"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/network"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/internal/testutils/q3fixture"
)

func TestEarlyTimeoutOnEntry(t *testing.T) {
	ctx := t.Context()
	c := newQ3Cluster(t, q3fixture.Options{Assignment: true, Weights: []uint64{1, 1, 1, 1}})
	a := c.activateAll()
	for _, node := range c.replicas {
		require.NoError(t, node.manager.startContext(ctx))
	}
	round := a.Slot + 12
	missing, proposal := c.omitUntil(a.Slot, round+1)
	r := c.byID(mustPeer(t, proposal.Block.Author))
	cm := r.manager
	require.Equal(t, round, cm.pacemaker.GetCurrentRound())
	require.Equal(t, a.Slot+1, cm.activity.since)
	// The omitted member still proposed to us. Its verified proposal
	// vetoes an early timeout even though every QC omitted its votes.
	require.Greater(t, cm.activity.signed[missing.String()], cm.activity.since)
	require.False(t, cm.silentLeader(round))
	// Model an observer that also missed those proposals.
	delete(cm.activity.signed, missing.String())
	require.True(t, cm.silentLeader(round))
	late := c.voteOf(c.byID(missing))
	require.Equal(t, round-1, late.VoteInfo.RoundNumber)
	qc := cm.blockStore().GetHighQc()
	require.NotContains(t, qc.Signatures, late.Author)
	b, err := cm.blockStore().Block(qc.GetRound())
	require.NoError(t, err)
	control := *b.ShardState.Control
	b.ShardState.Control.Phase = "committed"
	require.False(t, cm.silentLeader(round))
	*b.ShardState.Control = control

	// An invalid late vote cannot rescue the missing collector.
	bad := *late
	bad.Author = "unknown"
	require.ErrorContains(t, cm.onVoteMsg(ctx, &bad), "stale")
	require.NotContains(t, cm.activity.signed, bad.Author)
	bad = *late
	bad.Signature = nil
	require.ErrorContains(t, cm.onVoteMsg(ctx, &bad), "stale")
	cm.voteBuffer[late.Author] = late
	cm.replayVoteBuffer(ctx)
	require.True(t, cm.silentLeader(round))
	cm.forwardOnRoundEntry(ctx)
	cm.forwardOnRoundEntry(ctx)
	sent := r.net.SentMessages(network.ProtocolRootTimeout)
	require.NotEmpty(t, sent)
	first := sent[0].Message.(*abdrc.TimeoutMsg)
	require.Equal(t, round, first.Timeout.Round)
	require.Equal(t, round, cm.pacemaker.GetCurrentRound())
	stored, err := cm.safety.RecordedTimeout(a.Epoch, round)
	require.NoError(t, err)
	require.Equal(t, first.Signature, stored.Signature)
	cm.signingRefusal = func(uint64) error { return errors.New("fenced") }
	cm.onLocalTimeout(ctx)
	require.Len(t, r.net.SentMessages(network.ProtocolRootTimeout), len(sent))
	cm.signingRefusal = nil
	cm.onLocalTimeout(ctx)
	require.Len(t, r.net.SentMessages(network.ProtocolRootTimeout), 2*len(sent))
	require.Equal(t, first.Signature, r.net.SentMessages(network.ProtocolRootTimeout)[len(sent)].Message.(*abdrc.TimeoutMsg).Signature)

	// A genuine late vote is local evidence only. Replaying it later
	// cannot move its signed round forward or change the collected QC.
	require.ErrorContains(t, cm.onVoteMsg(ctx, late), "stale")
	require.False(t, cm.silentLeader(round))
	require.NotContains(t, qc.Signatures, late.Author)
	cm.pacemaker.Reset(ctx, round+1, nil, nil)
	require.ErrorContains(t, cm.onVoteMsg(ctx, late), "stale")
	require.Equal(t, round-1, cm.activity.signed[late.Author])

	// Only the restarting process loses its observation window.
	r.close()
	r.mustOpen(true)
	require.NoError(t, r.rt.Recover(ctx))
	require.NoError(t, r.manager.startContext(ctx))
	require.Equal(t, round, r.manager.activity.since)
	require.Empty(t, r.manager.activity.signed)
	require.False(t, r.manager.silentLeader(round))
	require.Equal(t, a.Slot+1, c.byID(missing).manager.activity.since)
}

func TestEarlyTimeoutObservations(t *testing.T) {
	ctx := t.Context()
	c := newQ3Cluster(t, q3fixture.Options{Assignment: true, Weights: []uint64{1, 1, 1, 1}})
	a := c.activateAll()
	c.firstProposal(a.Slot)
	voter := c.replicas[0]
	voter.manager.onLocalTimeout(ctx)
	timeout := voter.net.SentMessages(network.ProtocolRootTimeout)[0].Message.(*abdrc.TimeoutMsg)
	cm := c.replicas[1].manager
	cm.activity = &leaderActivity{since: a.Slot, signed: make(map[string]uint64)}
	cm.pacemaker.Reset(ctx, a.Slot+1, nil, nil)
	bad := *timeout
	bad.Signature = nil
	require.ErrorIs(t, cm.onTimeoutMsg(ctx, &bad), errStaleTimeoutVote)
	require.Empty(t, cm.activity.signed)
	require.ErrorIs(t, cm.onTimeoutMsg(ctx, timeout), errStaleTimeoutVote)
	require.Equal(t, a.Slot+1, cm.activity.signed[timeout.Author])
	r := cm.pacemaker.GetCurrentRound()
	cm.observeSignature(timeout.Author, a.Epoch+1, r, nil)
	cm.observeSignature(timeout.Author, a.Epoch, r+2, nil)
	require.Equal(t, r-1, cm.activity.signed[timeout.Author])
	cm.observeSignature(timeout.Author, a.Epoch, r+1, nil)
	cm.observeSignature(timeout.Author, a.Epoch, r, nil)
	require.Equal(t, r+1, cm.activity.signed[timeout.Author])
}

// Exercise the first recovery owner over a 600 ms round trip. Fast
// collectors can close a QC in 450 ms, before its vote arrives.
func TestEarlyTimeoutDistantLive(t *testing.T) {
	if os.Getenv("BFT_LEADER_SIM") != "1" {
		t.Skip("four live managers through the first recovery run")
	}
	c := newEqualLiveRate(t, 3*time.Second, 900*time.Millisecond, q3fixture.Options{}, nil, "a", "b", "c", "d")
	m := c.nodes[0].r.manager
	run := m.epochAnchor.Slot + 1 + 20 + 252
	slow, err := m.leaderSelector.GetLeaderForRound(run)
	require.NoError(t, err)
	base := c.net.getFilter()
	delivery := &skewedNet{boxes: maps.Clone(c.net.boxes)}
	var timeouts, late atomic.Int64
	c.net.setFilter(func(from, to peer.ID, msg any) bool {
		if base(from, to, msg) {
			return true
		}
		if _, ok := msg.(*abdrc.TimeoutMsg); ok {
			timeouts.Add(1)
		}
		if (from == slow) == (to == slow) {
			return false
		}
		if _, ok := msg.(*abdrc.VoteMsg); ok && from == slow {
			late.Add(1)
		}
		time.AfterFunc(300*time.Millisecond, func() { _, _ = delivery.deliver(from, to, msg) })
		return true
	})
	c.start(c.all()...)
	defer c.stopAll()
	require.Eventually(t, func() bool {
		for _, name := range c.all() {
			if c.committedRound(name) < run+5 {
				return false
			}
		}
		return true
	}, 4*time.Minute, 100*time.Millisecond)
	t.Logf("first recovery round %d, distant votes sent %d, timeout sends %d", run, late.Load(), timeouts.Load())
	require.Positive(t, late.Load())
	require.Zero(t, timeouts.Load())
}
