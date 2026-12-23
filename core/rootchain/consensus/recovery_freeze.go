package consensus

import (
	"context"
	"crypto/sha256"
	"errors"

	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
)

// fetchCheckpointFreeze is called after recovery staging authenticates the
// checkpoint. The referenced bytes do not supply the checkpoint's control state.
func (x *ConsensusManager) fetchCheckpointFreeze(ctx context.Context, head *abdrc.CommittedBlock) ([]byte, error) {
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
	if x.blockStore().HasWitness(hash) {
		return nil, nil
	}
	if x.witnesses == nil {
		return nil, storage.ErrWitnessUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, outsideRoundFetchBudget)
	defer cancel()
	raw, err := x.fetchFromPeers(ctx, hash, x.witnessPeers(head.Block))
	if err != nil || len(raw) == 0 || len(raw) > storage.MaxCandidateBytes || sha256.Sum256(raw) != hash {
		return nil, errors.Join(storage.ErrWitnessUnavailable, err)
	}
	return raw, nil
}
