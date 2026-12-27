package consensus

import (
	"context"
	"crypto/sha256"
	"errors"

	"github.com/libp2p/go-libp2p/core/peer"

	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
)

// Only an authenticated checkpoint can promote its named companion.
func (x *ConsensusManager) prepareFreeze(head *abdrc.CommittedBlock, order func([]peer.ID) []peer.ID) (func(context.Context) ([]byte, error), error) {
	if head.Anchor != nil || head.Control == nil {
		return nil, nil
	}
	digest := head.Control.FreezeCompanionHash
	if len(digest) == 0 {
		if x.blockStore().DerivedRules() && (head.Control.Phase == "endorsed" || head.Control.Phase == "committed") {
			return nil, storage.ErrHandoffRecord
		}
		return nil, nil
	}
	if len(digest) != sha256.Size {
		return nil, storage.ErrHandoffRecord
	}
	hash := [sha256.Size]byte(digest)
	if x.blockStore().HasCheckpointWitness(hash) {
		return nil, nil
	}
	if x.witnesses == nil {
		return nil, storage.ErrWitnessUnavailable
	}
	peers := order(x.witnessPeers(head.Block))
	return func(ctx context.Context) ([]byte, error) {
		ctx, cancel := context.WithTimeout(ctx, outsideRoundFetchBudget)
		defer cancel()
		raw, err := x.fetchFromPeers(ctx, hash, peers)
		if err != nil || len(raw) == 0 || len(raw) > storage.MaxCandidateBytes || sha256.Sum256(raw) != hash {
			return nil, errors.Join(storage.ErrWitnessUnavailable, err)
		}
		return raw, nil
	}, nil
}
