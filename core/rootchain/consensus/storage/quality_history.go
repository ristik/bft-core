package storage

import (
	"bytes"
	"fmt"

	"github.com/unicitynetwork/bft-core/core/continuity/quality"
	"github.com/unicitynetwork/bft-go-base/types"
)

var qualityPairPrefix = []byte("quality-pair/")

func qualityPairKey(network types.NetworkID, partition types.PartitionID, shard types.ShardID, trHash [32]byte) ([]byte, error) {
	encoded, err := types.Cbor.Marshal([]any{uint64(network), uint64(partition), shard.Bytes(), trHash[:]})
	if err != nil {
		return nil, err
	}
	if len(encoded) > 128 {
		return nil, quality.ErrLength
	}
	return append(bytes.Clone(qualityPairPrefix), encoded...), nil
}

// Keep one immutable preimage under the scope of its certified authorization.
// This participates in the same pending/durable projection and receipt as cuts.
func retainQualityPairs(meta metadataBucket, block *ExecutedBlock) error {
	for _, si := range block.ShardState.States {
		if si.Stat.Summary == nil {
			continue
		}
		last := si.LastCR
		if last == nil || last.UC.UnicitySeal == nil {
			return quality.ErrMissing
		}
		if last.Partition != si.PartitionID || !last.Shard.Equal(si.ShardID) ||
			block.ShardState.Control == nil || uint64(last.UC.UnicitySeal.NetworkID) != block.ShardState.Control.Network {
			return quality.ErrMismatch
		}
		pair, err := quality.DecodePair(last.QualityPair)
		if err != nil {
			return err
		}
		stat := pair.StatHash()
		if !bytes.Equal(stat[:], last.Technical.StatHash) {
			return quality.ErrMismatch
		}
		trHash, err := last.Technical.Hash()
		if err != nil {
			return err
		}
		if len(trHash) != 32 || !bytes.Equal(trHash, last.UC.TRHash) {
			return quality.ErrMismatch
		}
		key, err := qualityPairKey(last.UC.UnicitySeal.NetworkID, si.PartitionID, si.ShardID, [32]byte(trHash))
		if err != nil {
			return err
		}
		if err = putExactHistory(meta, key, last.QualityPair); err != nil {
			return fmt.Errorf("retaining quality pair: %w", err)
		}
	}
	return nil
}

// QualityPair reads an immutable, scoped response preimage through both
// replica and durable history. Its caller verifies the authenticated TR.
func (db BoltDB) QualityPair(network types.NetworkID, partition types.PartitionID, shard types.ShardID, trHash [32]byte) ([]byte, error) {
	key, err := qualityPairKey(network, partition, shard, trHash)
	if err != nil {
		return nil, err
	}
	var raw []byte
	err = db.viewHistory(func(history historySnapshot) error {
		value, err := history.value(key)
		if err != nil {
			return err
		}
		if value == nil {
			return quality.ErrMissing
		}
		if _, err = quality.DecodePair(value); err != nil {
			return err
		}
		raw = bytes.Clone(value)
		return nil
	})
	return raw, err
}
