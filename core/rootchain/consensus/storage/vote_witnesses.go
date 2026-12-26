package storage

import (
	"bytes"
	"crypto/sha256"
	"fmt"

	"go.etcd.io/bbolt"

	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
)

var bucketVoteWitnesses = []byte("vote-witnesses")

// Keep the bytes of each new row in the vote's signing transaction. The
// replica already holds the executed block and its checked witnesses.
func (db BoltDB) keepVoteWitnesses(tx *bbolt.Tx, branch []*rctypes.BlockData, add map[uint64][]byte) error {
	b := tx.Bucket(bucketVoteWitnesses)
	for _, block := range branch {
		if add[block.Round] == nil || block.Payload == nil {
			continue
		}
		for _, control := range block.Payload.PosControls {
			if !control.CarriesWitness() {
				continue
			}
			hash := control.WitnessHash
			if b != nil && b.Get(hash[:]) != nil {
				continue
			}
			raw, err := db.replicaWitness(hash)
			if err != nil {
				return err
			}
			if len(raw) == 0 || len(raw) > WitnessBound(control.Op) || sha256.Sum256(raw) != hash {
				return fmt.Errorf("%w: voted block %d", ErrWitnessStore, block.Round)
			}
			if b == nil {
				b, err = tx.CreateBucket(bucketVoteWitnesses)
				if err != nil {
					return err
				}
			}
			if err := b.Put(hash[:], raw); err != nil {
				return err
			}
		}
	}
	return nil
}

// Only a removal or replacement can orphan a hash. Derive the remaining
// references from the retained rows, including a sibling branch at the lock.
func pruneVoteWitnesses(tx *bbolt.Tx, epoch uint64, removed bool) error {
	b := tx.Bucket(bucketVoteWitnesses)
	if !removed || b == nil {
		return nil
	}
	used := make(map[[32]byte]bool)
	if err := tx.Bucket(bucketVoteBlocks).ForEach(func(key, row []byte) error {
		block := unpackVoteBlock(key, row, epoch)
		if block == nil || block.Payload == nil {
			return ErrWitnessStore
		}
		for _, control := range block.Payload.PosControls {
			if control.CarriesWitness() {
				used[control.WitnessHash] = true
			}
		}
		return nil
	}); err != nil {
		return err
	}
	var drop [][]byte
	if err := b.ForEach(func(key, _ []byte) error {
		if len(key) != sha256.Size || !used[[32]byte(key)] {
			drop = append(drop, bytes.Clone(key))
		}
		return nil
	}); err != nil {
		return err
	}
	for _, key := range drop {
		if err := b.Delete(key); err != nil {
			return err
		}
	}
	if len(used) == 0 {
		return tx.DeleteBucket(bucketVoteWitnesses)
	}
	return nil
}

func (db BoltDB) voteWitness(hash [32]byte) (raw []byte, err error) {
	err = db.signingDB().View(func(tx *bbolt.Tx) error {
		if b := tx.Bucket(bucketVoteWitnesses); b != nil {
			if data := b.Get(hash[:]); data != nil {
				if len(data) > MaxWitnessBytes || sha256.Sum256(data) != hash {
					return ErrWitnessStore
				}
				raw = bytes.Clone(data)
			}
		}
		return nil
	})
	return raw, err
}
