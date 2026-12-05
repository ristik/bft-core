package consensus

import (
	"context"
	"crypto/sha256"
	"errors"
	"time"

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
		if x.VRReadinessProjection() != nil && (head.Control.Phase == "endorsed" || head.Control.Phase == "committed") {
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
	budget := 5 * time.Second
	if x.params.LocalTimeout > 0 {
		budget = x.params.LocalTimeout / 2
	}
	ctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	raw, err := x.witnesses(ctx, hash, x.witnessPeers(head.Block), storage.MaxEVMWitnessBytes)
	if err != nil || len(raw) == 0 || len(raw) > storage.MaxEVMWitnessBytes || sha256.Sum256(raw) != hash {
		return nil, errors.Join(storage.ErrWitnessUnavailable, err)
	}
	return raw, nil
}
