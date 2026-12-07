package storage

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-go-base/types"
)

// The Freeze of a chain of the checkpoint profile is self-contained: besides the state fields, the shard its bound parent identifies must be the sole
// EVM shard of the configurations (Prepare's selector). A second EVM shard that presents another block does not disturb the parent's selection
// (frozenShard), so only this check refuses it.
func TestTheCheckpointFreezeNeedsTheSoleEVMShard(t *testing.T) {
	parent := bytes.Repeat([]byte{0x42}, 32)
	evm := types.PartitionShardID{PartitionID: 8}
	agg := types.PartitionShardID{PartitionID: 9}
	other := types.PartitionShardID{PartitionID: 10}
	ir := func(block []byte) *types.InputRecord {
		return &types.InputRecord{Version: 1, RoundNumber: 7, Epoch: 1, PreviousHash: bytes.Repeat([]byte{1}, 32), Hash: bytes.Repeat([]byte{2}, 32),
			BlockHash: bytes.Clone(block), SummaryValue: []byte{}, Timestamp: types.NewTimestamp(), ETHash: bytes.Repeat([]byte{3}, 32)}
	}
	base := func() (ShardStates, map[types.PartitionShardID]*types.PartitionDescriptionRecord) {
		conf := bytes.Repeat([]byte{4}, 32)
		return ShardStates{States: map[types.PartitionShardID]*ShardInfo{
			evm:   {ShardConfHash: conf, IR: ir(parent)},
			agg:   {ShardConfHash: conf, IR: ir(bytes.Repeat([]byte{5}, 32))},
			other: {ShardConfHash: conf, IR: ir(bytes.Repeat([]byte{6}, 32))},
		}}, map[types.PartitionShardID]*types.PartitionDescriptionRecord{
			evm: {PartitionTypeID: evmPartitionTypeID}, agg: {PartitionTypeID: 9}, other: {PartitionTypeID: 9},
		}
	}
	state, configs := base()
	frozen, err := frozenShard(state, configs, parent)
	require.NoError(t, err)
	require.NoError(t, checkFreezeCheckpoint(state, configs, frozen))

	state, configs = base()
	configs[other].PartitionTypeID = evmPartitionTypeID
	frozen, err = frozenShard(state, configs, parent)
	require.NoError(t, err, "the parent still identifies one EVM shard")
	require.Equal(t, evm, frozen)
	require.ErrorIs(t, checkFreezeCheckpoint(state, configs, frozen), ErrCheckpointState, "a second EVM shard")

	state, configs = base()
	require.ErrorIs(t, checkFreezeCheckpoint(state, configs, agg), ErrCheckpointState, "not the EVM shard")

	state, configs = base()
	state.States[evm].IR.RoundNumber = 0
	require.ErrorIs(t, checkFreezeCheckpoint(state, configs, evm), ErrCheckpointState, "the state fields")
}
