package consensus

import (
	"slices"
	"testing"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/core/epoch/runtime"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/internal/testutils/q3fixture"
)

// Capture real replies at four consecutive positions. A stale snapshot
// without the requested block must leave the request live for the next
// holder. The cases where an older peer DOES have the block are driven
// separately below: those need a timeout between certifications.
func TestRootCatchupPositions(t *testing.T) {
	c := newAnchorCluster(t)
	names := []string{"anchor", "first", "later", "later+1"}
	var replies []*abdrc.StateMsg
	var child []*rctypes.QuorumCert
	for i := 0; i <= len(names)+1; i++ {
		next := c.advance()
		s := clone(t, c.state())
		require.Equal(t, c.anchor.Slot+uint64(i), s.CommittedHead.GetRound())
		require.Equal(t, s.CommittedHead.GetRound()+1, next.Block.Qc.GetRound())
		replies = append(replies, s)
		child = append(child, next.Block.Qc)
	}
	source := firstReplica(c.replicas)
	for own, a := range names {
		for peerIndex, b := range names {
			t.Run(a+"/"+b, func(t *testing.T) {
				m := restartedRoot(t, source)
				defer m.recovery.Clear()
				ctx := t.Context()
				if own > 0 {
					require.NoError(t, m.sendRecoveryRequests(ctx, child[own]))
					require.NoError(t, m.onStateResponse(ctx, clone(t, replies[own])))
				}
				floor := c.anchor.Slot + uint64(own)
				require.Equal(t, floor, m.blockStore().CommittedRound())
				// A previously signed timeout can be above the head and the
				// requested QC. Neither safety mark belongs to the replay.
				require.NoError(t, m.safety.storage.SetHighestQcRound(floor+1, floor+5))
				result := "recover"
				holder := peerIndex
				if own > peerIndex {
					holder = own + 1
					result = "refuse missing target, then recover"
				}
				target := child[holder]
				require.NoError(t, m.sendRecoveryRequests(ctx, target))
				require.True(t, m.recovery.InRecovery())
				before := m.blockStore()
				if holder != peerIndex {
					require.Error(t, m.onStateResponse(ctx, clone(t, replies[peerIndex])))
					require.Same(t, before, m.blockStore())
					require.True(t, m.recovery.InRecovery())
				}
				response := clone(t, replies[holder])
				// A proposal at the next round is not certified. A different
				// version on the answering root must not occupy that round.
				tip := clone(t, c.proposals[holder+1].Block)
				tip.Timestamp++
				response.Pending = append(response.Pending, tip)
				slices.Reverse(response.Pending)
				require.NoError(t, m.onStateResponse(ctx, response))
				require.False(t, m.recovery.InRecovery())
				require.Equal(t, target.GetRound()-1, m.blockStore().CommittedRound())
				require.Equal(t, target.GetRound(), m.blockStore().GetHighQc().GetRound())
				_, err := m.blockStore().Block(tip.Round)
				require.Error(t, err)
				require.Equal(t, floor+1, mustRound(t, m.safety.storage.GetHighestQcRound))
				require.Equal(t, floor+5, mustRound(t, m.safety.storage.GetHighestVotedRound))
				// Other voters certified the real proposal. Even a root
				// which cannot vote again yet must make the next commit.
				_, err = m.blockStore().Add(c.proposals[holder+1].Block, m.irReqVerifier)
				require.NoError(t, err)
				require.NoError(t, m.processQC(ctx, child[holder+1]))
				require.Equal(t, target.GetRound(), m.blockStore().CommittedRound())
				head := revState(t, m).CommittedHead
				require.NotNil(t, head.Qc)
				require.NotNil(t, head.CommitQc)
				t.Logf("position | %s | %s | %s | next commit %d", a, b, result, m.blockStore().CommittedRound())
			})
		}
	}
}

// One root alone committed the block. The peer holds a certified
// descendant above it after a timeout. Check the local root and the target
// before delivering the genuine reply to the very same request.
func TestRootCatchupOlderReply(t *testing.T) {
	for i, name := range []string{"first/anchor", "later/first", "later+1/later"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			revAhead(t, i, func(t *testing.T, live map[peer.ID]*anchorReplica, lag *anchorReplica, q *abdrc.ProposalMsg, _ int) (int, map[string]int) {
				m := lag.manager
				ctx := t.Context()
				require.True(t, m.recovery.InRecovery())
				before := m.blockStore()
				floor := before.CommittedRound()
				lock := mustRound(t, m.safety.storage.GetHighestQcRound)
				voted := mustRound(t, m.safety.storage.GetHighestVotedRound)
				var reply *abdrc.StateMsg
				for _, r := range live {
					if r != lag {
						reply = clone(t, revState(t, r.manager))
						break
					}
				}
				require.Equal(t, floor-1, reply.CommittedHead.GetRound())
				target := q.Block.Qc.GetRound()
				require.Equal(t, target, m.recovery.ToRound())
				var body *rctypes.BlockData
				for _, b := range reply.Pending {
					if b.Round == target {
						body = b
					}
				}
				require.NotNil(t, body)
				require.Equal(t, floor, body.GetParentRound())
				bad := clone(t, body)
				bad.Timestamp++
				wrong := &abdrc.StateMsg{CommittedHead: reply.CommittedHead, Pending: []*rctypes.BlockData{bad}}
				require.ErrorContains(t, m.onStateResponse(ctx, wrong), "recovery target")
				// Even a quorum-signed parent for this round must match the
				// exact committed state held here. No peer snapshot is used.
				bad = clone(t, body)
				bad.Qc.VoteInfo.CurrentRootHash[0] ^= 1
				revResign(t, &anchorCluster{replicas: live}, bad.Qc)
				wrong.Pending[0] = bad
				require.ErrorContains(t, m.onStateResponse(ctx, wrong), "does not certify the recovered block")
				if reply.CommittedHead.Anchor != nil {
					alien := clone(t, reply)
					alien.CommittedHead.Anchor.GenesisID[0] ^= 1
					alien.CommittedHead.Block.Anchor.GenesisID[0] ^= 1
					require.Error(t, m.onStateResponse(ctx, alien))
				} else {
					detached := clone(t, body)
					detached.Qc = reply.CommittedHead.Qc
					wrong.Pending[0] = detached
					require.ErrorContains(t, m.onStateResponse(ctx, wrong), "does not extend replay base")
				}
				require.Same(t, before, m.blockStore())
				require.True(t, m.recovery.InRecovery())
				require.Equal(t, voted, mustRound(t, m.safety.storage.GetHighestVotedRound))
				require.Equal(t, lock, mustRound(t, m.safety.storage.GetHighestQcRound))
				// No common prefix bodies are needed. The first QC checked
				// against execution is the one for our own committed root.
				reply.Pending = []*rctypes.BlockData{body}
				require.NoError(t, m.onStateResponse(ctx, reply))
				require.False(t, m.recovery.InRecovery())
				require.Equal(t, floor, m.blockStore().CommittedRound())
				require.Equal(t, target, m.blockStore().GetHighQc().GetRound())
				require.GreaterOrEqual(t, mustRound(t, m.safety.storage.GetHighestQcRound), lock)
				require.GreaterOrEqual(t, mustRound(t, m.safety.storage.GetHighestVotedRound), voted)
				revLive(false)(t, live, lag, q, 0)
				t.Logf("position | %d | %d | recover certified descendant %d | next commit reached %d", floor, floor-1, target, m.blockStore().CommittedRound())
				return 4, nil
			})
		})
	}
}

// A state reply is never an activation. Recover a real first commit after
// two changes, with a different committee and weights in the last epoch.
func TestRootCatchupAfterTwoChanges(t *testing.T) {
	ctx := t.Context()
	first := q3fixture.New(t, q3fixture.Options{})
	second := q3fixture.New(t, q3fixture.Options{After: first, Weights: []uint64{1, 1, 6, 1}})
	c := &q3Cluster{t: t, f: first}
	for _, node := range second.NewNodes {
		r := newQ3Replica(t, first, node)
		r.noCheckpoint = true
		r.mustOpen(true)
		t.Cleanup(r.close)
		r.activate()
		r.restart()
		require.NoError(t, r.rt.Activate(ctx, secondBundle(second)))
		r.startConsensus()
		c.replicas = append(c.replicas, r)
	}
	a := c.replicas[0].manager.epochAnchor
	c.firstProposal(a.Slot)
	props := []*abdrc.ProposalMsg{c.proposal}
	c.advance(&props)
	c.advance(&props)
	leader, err := c.replicas[0].manager.leaderSelector.GetLeaderForRound(a.Slot + 3)
	require.NoError(t, err)
	reply := clone(t, revState(t, c.byID(leader).manager))
	require.Equal(t, a.Slot+1, reply.CommittedHead.GetRound())
	qc := props[2].Block.Qc

	lag := newQ3Replica(t, first, second.NewNodes[1])
	lag.noCheckpoint = true
	lag.durable = true
	lag.mustOpen(true)
	t.Cleanup(lag.close)
	require.NoError(t, lag.rt.Recover(ctx))
	for epoch, bundle := range []q3active.Bundle{lag.bundle(), secondBundle(second)} {
		m := lag.manager
		require.EqualValues(t, epoch+1, m.InstalledRootEpoch())
		require.ErrorIs(t, m.sendRecoveryRequests(ctx, qc), ErrVoteEpoch)
		require.False(t, m.recovery.InRecovery())
		require.NoError(t, lag.rt.Activate(ctx, bundle))
		lag.restart()
	}
	lag.startConsensus()
	m := lag.manager
	require.Equal(t, a, m.epochAnchor)
	require.NoError(t, m.sendRecoveryRequests(ctx, qc))
	defer m.recovery.Clear()
	require.NoError(t, m.onStateResponse(ctx, reply))
	require.False(t, m.recovery.InRecovery())
	lag.restart()
	require.EqualValues(t, 3, lag.manager.InstalledRootEpoch())
	require.Equal(t, a.Slot+1, lag.manager.blockStore().CommittedRound())
	require.Equal(t, qc.GetRound(), lag.manager.blockStore().GetHighQc().GetRound())
}

// A reply can include a different proposal for the round that triggered
// recovery. Only the signed proposal goes through normal admission.
func TestRootCatchupUsesSignedProposal(t *testing.T) {
	c := newAnchorCluster(t)
	c.advance()
	proposal := c.advance()
	state := clone(t, c.state())
	tip := clone(t, proposal.Block)
	tip.Timestamp++
	state.Pending = append(state.Pending, tip)
	m := restartedRoot(t, firstReplica(c.replicas))
	ctx := t.Context()
	require.ErrorContains(t, m.onProposalMsg(ctx, proposal), "triggers recovery")
	defer m.recovery.Clear()
	require.NoError(t, m.onStateResponse(ctx, state))
	require.False(t, m.recovery.InRecovery())
	executed, err := m.blockStore().Block(tip.Round)
	require.NoError(t, err)
	require.Equal(t, revBytes(t, proposal.Block), revBytes(t, executed.BlockData))
	require.Equal(t, tip.Round, mustRound(t, m.safety.storage.GetHighestVotedRound))
}
