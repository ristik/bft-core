package storage

import (
	"crypto/sha256"

	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
)

// Witnesses are private to one execution or replay until a block is written.
type Witnesses map[[32]byte][]byte

// OfferWitness makes a proposal's bytes available to peers and trial execution.
// Only the accepted block's write promotes them to durable storage.
func (x *BlockStore) OfferWitness(data []byte) error {
	if len(data) == 0 || len(data) > MaxWitnessBytes {
		return ErrWitnessStore
	}
	hash := sha256.Sum256(data)
	x.controlMu.Lock()
	defer x.controlMu.Unlock()
	if x.offered[hash] != nil {
		return nil
	}
	if x.offered == nil || x.offerSize+len(data) > abdrc.MaxStateFrame || len(x.offered) >= 128 {
		x.offered = make(Witnesses)
		x.offerSize = 0
	}
	x.offered[hash] = data
	x.offerSize += len(data)
	return nil
}

func (x *BlockStore) OfferedWitness(hash [32]byte) []byte {
	x.controlMu.RLock()
	defer x.controlMu.RUnlock()
	if data := x.proposed[hash]; data != nil {
		return data
	}
	return x.offered[hash]
}

// PinProposal keeps the latest proposal available even if submissions turn
// over the offer cache before the author processes its own message.
func (x *BlockStore) PinProposal(block *rctypes.BlockData) error {
	if len(block.Payload.PosControls) == 0 {
		return nil
	}
	_, selected := x.blockServices(block, nil)
	for _, c := range block.Payload.PosControls {
		if c.CarriesWitness() && selected[c.WitnessHash] == nil && !x.HasWitness(c.WitnessHash) {
			return ErrWitnessUnavailable
		}
	}
	x.controlMu.Lock()
	defer x.controlMu.Unlock()
	x.proposed = selected
	return nil
}

type blockWitnessSource struct {
	WitnessSource
	bytes Witnesses
}

func (s blockWitnessSource) Witness(hash [32]byte) ([]byte, error) {
	if data := s.bytes[hash]; data != nil {
		return data, nil
	}
	return s.WitnessSource.Witness(hash)
}

// Scope the lookup and the write to hashes actually named by this block.
func (x *BlockStore) blockServices(block *rctypes.BlockData, incoming Witnesses) (*PosServices, Witnesses) {
	svc := x.PosServices()
	if svc == nil || svc.Witnesses == nil || len(block.Payload.PosControls) == 0 {
		return svc, nil
	}
	var selected Witnesses
	for _, c := range block.Payload.PosControls {
		if !c.CarriesWitness() {
			continue
		}
		data := incoming[c.WitnessHash]
		if data == nil {
			data = x.OfferedWitness(c.WitnessHash)
		}
		// During local replay the signing store can be the only source.
		// Copy its bytes into the block write before the vote row is pruned.
		if data == nil && !x.HasCheckpointWitness(c.WitnessHash) {
			if store, ok := x.storage.(WitnessStore); ok {
				data, _ = store.Witness(c.WitnessHash)
			}
		}
		if data != nil {
			if selected == nil {
				selected = make(Witnesses)
			}
			selected[c.WitnessHash] = data
		}
	}
	if selected == nil {
		return svc, nil
	}
	local := *svc
	local.Witnesses = blockWitnessSource{svc.Witnesses, selected}
	return &local, selected
}
