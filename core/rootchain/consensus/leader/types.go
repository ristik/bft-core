package leader

import (
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
)

const UnknownLeader = ""

type BlockLoader func(round uint64) (*storage.ExecutedBlock, error)
