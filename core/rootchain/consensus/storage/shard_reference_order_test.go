package storage

import (
	"crypto"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/continuity/evmorder"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-go-base/types"
)

// The leader of an EVM shard's round is the seat of the fixed order at the shard's round, counted from the start of its assignment; when the
// round ends is judged by the shard's reference. Both come from the chain alone: roots that commit at other moments, and roots that start from
// a checkpoint, name the same leader, start and reference in every block, across a change of the shard's epoch too.
func TestEveryRootNamesTheSameLeaderAtEveryCommitTimingAndFromACheckpoint(t *testing.T) {
	const switchRound, blocks, seats = 60, 90, 5
	key := types.PartitionShardID{PartitionID: 1, ShardID: types.ShardID{}.Key()}
	timeouts, leaders := map[uint64]int{}, map[string]bool{}
	epochStarts := map[string]int{}
	for seed := range uint64(6) {
		rnd := rand.New(rand.NewPCG(seed, 7))
		c := newTestChainOn(t, t.TempDir(), newDB(t), chainShard{partition: 1, evm: seats, epochStarts: []uint64{1, switchRound}}, chainShard{partition: 2, epochStarts: []uint64{1}})
		c.t2 = 4
		d := follow(c)
		d.settle()

		// the order, built here from the configurations alone
		orders := map[uint64]*evmorder.Order{}
		for epoch, round := range map[uint64]uint64{0: 1, 1: switchRound} {
			confs, err := c.orch.ShardConfigs(round)
			require.NoError(t, err)
			conf := confs[key]
			require.Equal(t, epoch, conf.Epoch)
			ids, err := IndependentEVMIdentities(conf)
			require.NoError(t, err)
			require.Len(t, ids, seats)
			var order []evmorder.Seat
			for _, id := range ids {
				order = append(order, evmorder.Seat{ID: binary.BigEndian.Uint64(id.StakingID[24:]), NodeID: id.EVMNodeID})
			}
			orders[epoch], err = evmorder.New(conf.PartitionID, conf.ShardID, conf.Epoch, order)
			require.NoError(t, err)
		}
		start := map[uint64]uint64{0: 1}
		check := func(si *ShardInfo) {
			t.Helper()
			if _, ok := start[si.TR.Epoch]; !ok {
				start[si.TR.Epoch] = si.TR.Round // the first block of the assignment
			}
			require.Equal(t, start[si.TR.Epoch], si.AssignmentStart)
			require.Equal(t, orders[si.TR.Epoch].Leader(si.TR.Round-si.AssignmentStart).NodeID, si.TR.Leader)
			leaders[fmt.Sprint(seed, si.TR.Epoch, si.TR.Leader)] = true
		}

		var heads []*abdrc.StateMsg
		hiddenRound := uint64(0)
		for len(c.blocks) < blocks {
			c.skip = uint64(max(0, rnd.IntN(6)-4))
			if c.round+1+c.skip <= hiddenRound {
				c.skip = hiddenRound - c.round
			}
			parents, err := c.store.RequestParents(c.round, c.highQc)
			require.NoError(t, err)
			switching, err := c.store.SwitchingShardsForBlock(c.round, c.round+1+c.skip)
			require.NoError(t, err)
			_, switches := switching[key]
			before, _ := parents.Shard(1, types.ShardID{})
			due := !switches && !before.Reference.Inherited && c.round+1+c.skip >= before.Reference.Round+c.t2 &&
				before.Reference.T2TimeElapsed(parents.ParentTime(), before.T2Timeout)
			var changed, timedOut []types.PartitionID
			switch {
			case due:
				timedOut = []types.PartitionID{1}
				timeouts[before.TR.Epoch]++
			case rnd.IntN(3) == 0:
				changed = []types.PartitionID{1}
			}
			if rnd.IntN(2) == 0 {
				changed = append(changed, 2)
			}
			if rnd.IntN(8) == 0 { // a block whose certificate only some root sees; the chain goes on from its parent
				tip := c.round
				c.propose(changed, timedOut)
				block, err := c.store.Block(c.round)
				require.NoError(t, err)
				if si := block.ShardState.States[key]; si.TR.Epoch == before.TR.Epoch {
					check(si)
				}
				c.round, hiddenRound = tip, c.round
				continue
			}
			d.next(changed, timedOut)
			block, err := c.store.Block(c.round)
			require.NoError(t, err)
			si := block.ShardState.States[key]
			if si.TR.Epoch != before.TR.Epoch {
				require.Equal(t, before.TR.Round+1, si.AssignmentStart)
				epochStarts[fmt.Sprintf("inherited=%v", si.Reference.Inherited)]++
			}
			check(si)
			if len(c.blocks)%9 == 0 || si.TR.Epoch != before.TR.Epoch {
				heads = append(heads, received(t, c.state()))
			}
		}

		want := make([][]*ShardInfo, len(c.blocks))
		c.replayOn(t, newMemoryStore(), func(int) bool { return false }, nil, func(i int, p *RequestParents) { want[i] = p.Shards() })
		same := func(i int, p *RequestParents) {
			t.Helper()
			for j, si := range p.Shards() {
				require.Equal(t, want[i][j].Reference, si.Reference, "seed %d, block %d", seed, i)
				require.Equal(t, want[i][j].AssignmentStart, si.AssignmentStart)
				require.Equal(t, want[i][j].TR, si.TR)
			}
		}
		for range 6 {
			c.replayOn(t, newMemoryStore(), func(int) bool { return rnd.IntN(3) != 0 }, nil, same)
		}
		for _, head := range heads {
			store, err := NewFromState(crypto.SHA256, head.CommittedHead, newMemoryStore(), c.orch, c.log, GenesisPins{})
			require.NoError(t, err)
			c.feed(t, store, func(int) bool { return rnd.IntN(3) != 0 }, nil, same)
		}
	}
	require.Greater(t, timeouts[0], 10, "premise: timeouts in the first epoch")
	require.Greater(t, timeouts[1], 10, "premise: timeouts in the second epoch")
	require.Greater(t, len(leaders), 2*6*(seats-1), "premise: the leaders rotate")
	require.Len(t, epochStarts, 2, "premise: the shard's epoch changes with and without a change of the shard still waiting")
}
