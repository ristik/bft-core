package cmd

import (
	"context"
	"errors"
	"math"

	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/shardnode"
	"github.com/unicitynetwork/bft-core/evm/engineapi"
	"github.com/unicitynetwork/bft-core/evm/pos/state"
	"github.com/unicitynetwork/bft-core/evm/registry/schema"
	"github.com/unicitynetwork/bft-core/evm/registry/state"
)

func vrFeeCollectorResolver(registry [20]byte, code [32]byte) engineapi.FeeCollectorResolver {
	return func(ctx context.Context, eth *engineapi.EthClient, parent shardnode.BlockRef) ([20]byte, error) {
		if len(parent.Hash) != 32 || len(parent.StateRoot) != 32 || parent.Number == math.MaxUint64 {
			return [20]byte{}, errors.New("fee proof requires a certified parent hash, state root and child number")
		}
		source := evmstate.RPCProofSource{Client: eth, BlockHash: [32]byte(parent.Hash)}
		fees, err := vrstate.ReadFees(ctx, source, registry, code, [32]byte(parent.StateRoot))
		if err != nil {
			return [20]byte{}, err
		}
		return vrschema.FeesFor(parent.Number+1, fees).FeeCollector, nil
	}
}

// vrPaceSource reads the timing record of the registry in the state of a certified block, with a proof against its state root.
func vrPaceSource(eth evmstate.Caller, registry [20]byte, code [32]byte) shardnode.PaceSource {
	return func(ctx context.Context, parent shardnode.BlockRef) (certification.Pace, bool, error) {
		if len(parent.Hash) != 32 || len(parent.StateRoot) != 32 {
			return certification.Pace{}, false, errors.New("the proof needs a block hash and a state root")
		}
		source := evmstate.RPCProofSource{Client: eth, BlockHash: [32]byte(parent.Hash), RetryMissingBlock: true}
		p, err := vrstate.ReadParameters(ctx, source, registry, code, [32]byte(parent.StateRoot))
		if err != nil || p.Version == 0 {
			return certification.Pace{}, false, err
		}
		pace, err := certification.PaceOfMillis(p.RootRound, p.EarlyEnd, p.BlockInterval, p.T2)
		return pace, err == nil, err
	}
}
