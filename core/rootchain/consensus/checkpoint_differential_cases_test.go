package consensus

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	q3format "github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
)

// TestLiveCheckpointQuietShardWithAnOlderLastCR is the quiet-shard differential: the EVM shard certifies nothing for many root rounds before the
// boundary, so every committed round carries the same certified block at the same shard round and the boundary itself freezes a LastCR issued
// rounds earlier. The follower must report the reference's duties from those repeats, at H and after every suffix commit.
func TestLiveCheckpointQuietShardWithAnOlderLastCR(t *testing.T) {
	run := runGenesisDifferential(t, differentialOptions{
		suffix:       5,
		allDutiesAtH: true,
		beforeBoundary: func(c *rulesCluster) {
			// the shard stays quiet while the root commits: the boundary's parent chain is a run of repeats
			require.True(t, c.commits(1, 12, 30*time.Second), "the root commits many rounds with the shard quiet")
		},
	})
	evm := run.boundary.ShardInfo[0]
	require.NotNil(t, evm.UC)
	require.NotNil(t, evm.UC.InputRecord)
	require.NotNil(t, evm.UC.UnicitySeal)
	require.Less(t, evm.UC.UnicitySeal.RootChainRoundNumber, run.h, "the boundary freezes a LastCR issued before the boundary block")
	require.Less(t, evm.IR.RoundNumber, run.h, "the shard round lags the root round")
	// the certificate was issued by the epoch that signed it, which is the boundary block's own epoch here, not the successor's
	require.Equal(t, run.boundary.Block.Epoch, evm.UC.UnicitySeal.Epoch)
	require.Equal(t, uint64(1), evm.UC.UnicitySeal.Epoch)

	// the repeats: every interior commit carries the same certified block at the same shard round, with a certificate issued before the
	// boundary. A replay built from the changes only would leave a gap, and naming a shard round that was never certified would claim a block
	// that does not exist.
	interior := 0
	for _, round := range run.executed.rounds() {
		if round <= 2 || round >= run.h {
			continue
		}
		shard, ok := run.executed.shardAt(round)
		require.True(t, ok, "the commit at round %d carries its shard state", round)
		require.NotNil(t, shard.IR)
		require.Equal(t, evm.IR.RoundNumber, shard.IR.RoundNumber, "round %d repeats the shard round the boundary froze", round)
		require.Equal(t, evm.IR.BlockHash, shard.IR.BlockHash, "the certified block does not change across the quiet rounds")
		require.NotNil(t, shard.LastCR, "round %d still carries the certificate of the block it repeats", round)
		require.Equal(t, uint64(1), shard.LastCR.UC.UnicitySeal.Epoch,
			"the repeat's certificate is sealed by the epoch that issued it, not the boundary's successor")
		require.Less(t, shard.LastCR.UC.UnicitySeal.RootChainRoundNumber, run.h, "the repeat's certificate predates the boundary")
		interior++
	}
	require.Positive(t, interior, "the boundary's interior has quiet rounds")
}

// TestLiveCheckpointOpenAssignmentAckDifferential is the open-work differential: the boundary commits an epoch change whose EVM acknowledgement is
// still open (the control carries the unacknowledged frozen parent). The work is outstanding at the boundary, and the follower must account for it
// exactly as the reference does at H and after every suffix commit: it is not resolved, and it does not make the follower claim a completeness the
// chain does not have.
func TestLiveCheckpointOpenAssignmentAckDifferential(t *testing.T) {
	run := runGenesisDifferential(t, differentialOptions{suffix: 5, allDutiesAtH: true})
	control := run.boundary.Control
	require.NotNil(t, control)
	require.Equal(t, "committed", control.Phase, "the boundary commits the epoch change")
	require.NotEmpty(t, control.UnackedParent, "the root-only step's parent is frozen until the EVM shard certifies a block after it")
	require.Less(t, control.OrderedRound, run.h)
	// the work is open at the boundary and stays open over the suffix the harness can produce: no duty may report it as resolved
	for _, duty := range run.follower.cm.CheckpointDuties().Duties {
		require.Zero(t, duty.Work["resolvedElections"], "duty %s must not report an election resolved at the boundary", duty.Kind)
	}
}

// TestLiveEpochChangeRefusedWhileTheBoundaryAckIsOpen pins why the two-boundary differential needs a shard node: a chain whose boundary's EVM
// acknowledgement is still open refuses to plan the next epoch change, so the same EVM block cannot be frozen twice by this harness. The refusal is
// the chain's own acknowledgement prerequisite, and it is what keeps a root-only step from binding the same stalled parent again.
func TestLiveEpochChangeRefusedWhileTheBoundaryAckIsOpen(t *testing.T) {
	c := newGenesisRulesClusterOf(t, q3format.Q3ConfigCheckpointConsent)
	reference := c.roots[0]
	c.run()
	require.True(t, c.commits(1, 4, 30*time.Second), "the chain commits its first ordinary blocks")
	require.NoError(t, c.handoff(func() abdrc.HandoffApprovalMsg { return c.plan(nil) }))
	c.all(30*time.Second, "the incumbents installed the executed handoff", func(r *rulesRoot) bool { return r.cm.InstalledRootEpoch() == 2 })
	require.True(t, c.commits(2, 3, 30*time.Second), "the chain commits in the successor epoch")
	bundle, ok, err := reference.rt.StagedBundle(2)
	require.NoError(t, err)
	require.True(t, ok)
	require.NotEmpty(t, bundle.Snapshot.Control.UnackedParent)
	require.Len(t, bundle.Snapshot.ShardInfo, 1)
	// the frozen parent the boundary carries is still the EVM block the boundary froze: any new Prepare would bind that same stalled parent, so the
	// executor refuses it (block_executor.go: the root-only handoff has no EVM block after its frozen parent yet)
	require.Equal(t, []byte(bundle.Snapshot.ShardInfo[0].IR.BlockHash), []byte(bundle.Snapshot.Control.UnackedParent))
	require.NoError(t, reference.cm.AcceptHandoffIntent(c.planEpoch(3, nil)))
	prepared := false
	for deadline := time.Now().Add(3 * time.Second); !prepared && time.Now().Before(deadline); {
		for _, r := range c.roots {
			state, err := r.cm.GetState()
			if err == nil && state.CommittedHead != nil && state.CommittedHead.Control != nil && state.CommittedHead.Control.Phase == "prepared" {
				prepared = true
			}
		}
		if !prepared {
			time.Sleep(20 * time.Millisecond)
		}
	}
	require.False(t, prepared, "the second epoch change is refused while the first boundary's EVM acknowledgement is open")
}
