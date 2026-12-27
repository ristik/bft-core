package cmd

import (
	"github.com/unicitynetwork/bft-core/core/continuity/quality"
	"github.com/unicitynetwork/bft-core/core/network"
	"github.com/unicitynetwork/bft-core/core/rootchain"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus"
	"github.com/unicitynetwork/bft-go-base/types"
)

// serveRootQualityDelivery resolves the scope from the genesis shard
// configurations. The lookup follows the active block store, whose immutable
// history includes pairs issued by predecessor authorities after a handoff.
func serveRootQualityDelivery(host *network.Peer, node *rootchain.Node, cm *consensus.ConsensusManager, configs []*types.PartitionDescriptionRecord) func() {
	scopes := make(map[types.PartitionShardID]types.NetworkID)
	for _, conf := range configs {
		if conf.PartitionParams[qualityProfileParam] != "" {
			scopes[types.PartitionShardID{PartitionID: conf.PartitionID, ShardID: conf.ShardID.Key()}] = conf.NetworkID
		}
	}
	if len(scopes) == 0 {
		return func() {}
	}
	governed := func(partition types.PartitionID, shard types.ShardID) bool {
		_, ok := scopes[types.PartitionShardID{PartitionID: partition, ShardID: shard.Key()}]
		return ok
	}
	allowed := func(key network.QualityPairKey) bool {
		n, ok := scopes[types.PartitionShardID{PartitionID: key.Partition, ShardID: key.Shard.Key()}]
		return ok && n == key.Network
	}
	lookup := func(key network.QualityPairKey) ([]byte, error) {
		if !allowed(key) {
			return nil, quality.ErrMismatch
		}
		store, ok := cm.VRStore().GetDB().(interface {
			QualityPair(types.NetworkID, types.PartitionID, types.ShardID, [32]byte) ([]byte, error)
		})
		if !ok {
			return nil, quality.ErrMissing
		}
		return store.QualityPair(key.Network, key.Partition, key.Shard, key.TRHash)
	}
	node.SetQualityDelivery(governed, lookup)
	host.RegisterProtocolHandler(network.ProtocolQualityPair, network.NewQualityPairServer(allowed, lookup).Handler)
	return func() { host.RemoveProtocolHandler(network.ProtocolQualityPair) }
}
