package main

import (
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-go-base/types"
)

func TestFrozenEVMShardConfigUsesAppliedShardEpoch(t *testing.T) {
	snapshot := &abdrc.CommittedBlock{
		Block: &rctypes.BlockData{Epoch: 11},
		ShardInfo: []abdrc.ShardInfo{
			{Partition: 1, TR: &certification.TechnicalRecord{Epoch: 7}},
			{Partition: 8, IR: &types.InputRecord{Epoch: 0}, TR: &certification.TechnicalRecord{Epoch: 1}},
		},
	}
	query, err := frozenEVMShardConfig(snapshot)
	require.NoError(t, err)
	require.Equal(t, shardConfigQuery{Partition: 8, Shard: "0x80", Epoch: 1}, query)
	snapshot.ShardInfo[1].TR = nil
	_, err = frozenEVMShardConfig(snapshot)
	require.Error(t, err)
}
