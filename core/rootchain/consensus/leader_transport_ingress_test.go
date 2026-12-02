package consensus_test

import (
	"context"

	"github.com/unicitynetwork/bft-core/core/network"
	"github.com/unicitynetwork/bft-core/core/rootchain"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus"
)

func init() {
	consensus.SetNewRootNode(func(p *network.Peer, n consensus.RootPartitionNet, cm *consensus.ConsensusManager, obs network.Observability) (interface {
		Run(context.Context) error
	}, error) {
		return rootchain.New(p, n, cm, obs)
	})
}
