package storage

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"

	"go.etcd.io/bbolt"

	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
)

var keyWitness = []byte("p85/witness/")

// MaxWitnessBytes bounds one retained control witness: the closure archive bundle bound.
const MaxWitnessBytes = 64 << 20

// MaxEVMWitnessBytes bounds the EVM storage-proof witness of a Retirement or RejectResult: evmstate.MaxWitnessBytes, which the executor enforces. A test in the node package pins the two together.
const MaxEVMWitnessBytes = 1 << 20

// WitnessBound is the largest witness a control of the given op may commit to; a pull of its witness refuses a longer one before it
// allocates, and a larger one could not be applied anyway.
func WitnessBound(op uint64) int {
	switch op {
	case rctypes.OpRetirement, rctypes.OpRejectResult:
		return MaxEVMWitnessBytes
	}
	return MaxWitnessBytes
}

var (
	// ErrWitnessStore reports a witness that cannot be retained.
	ErrWitnessStore = errors.New("P85 witness store: witness refused")
	// ErrNoWitnessStore reports a block store that cannot retain control witnesses.
	ErrNoWitnessStore = errors.New("P85 witness store: the block store cannot retain witnesses")
)

// WitnessStore retains control witnesses by their SHA-256, the identifier a control commits to. A witness is immutable evidence: it is
// kept for replay and never rewritten. A store that wraps another must forward both methods.
type WitnessStore interface {
	StoreWitness(hash [32]byte, data []byte) error
	// Witness returns the retained bytes, or nil when none are retained.
	Witness(hash [32]byte) ([]byte, error)
	// HasWitness reports whether the witness is retained, without reading it (a witness can be tens of megabytes).
	HasWitness(hash [32]byte) (bool, error)
}

func witnessKey(hash [32]byte) []byte { return append(append([]byte(nil), keyWitness...), hash[:]...) }

// StoreWitness retains data under its SHA-256; data that does not hash to it is refused. A repeat is a no-op.
func (db BoltDB) StoreWitness(hash [32]byte, data []byte) error {
	if len(data) == 0 || len(data) > MaxWitnessBytes || sha256.Sum256(data) != hash {
		return fmt.Errorf("%w: %d bytes do not hash to %x", ErrWitnessStore, len(data), hash)
	}
	return db.updateReplica(func(_ *bbolt.Tx, b metadataBucket) error {
		return putWitness(b, hash, data)
	})
}

func putWitness(b metadataBucket, hash [32]byte, data []byte) error {
	key := witnessKey(hash)
	if b.Get(key) != nil {
		return nil
	}
	return b.Put(key, data)
}

// HasWitness reports whether a witness is retained under the hash.
func (db BoltDB) HasWitness(hash [32]byte) (bool, error) {
	has, err := db.HasReplicaWitness(hash)
	if err == nil && !has && db.boundary != nil {
		raw, err := db.voteWitness(hash)
		return raw != nil, err
	}
	return has, err
}

// HasReplicaWitness checks the chain's metadata, independent of vote retention.
func (db BoltDB) HasReplicaWitness(hash [32]byte) (has bool, err error) {
	err = db.db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket(bucketMetadata)
		if b == nil {
			return errors.New("metadata bucket not found")
		}
		has = b.Get(witnessKey(hash)) != nil
		return nil
	})
	return has, err
}

// Witness returns the retained witness, or nil.
func (db BoltDB) Witness(hash [32]byte) ([]byte, error) {
	out, err := db.replicaWitness(hash)
	if err == nil && out == nil && db.boundary != nil {
		return db.voteWitness(hash)
	}
	return out, err
}

func (db BoltDB) replicaWitness(hash [32]byte) (out []byte, err error) {
	err = db.db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket(bucketMetadata)
		if b == nil {
			return errors.New("metadata bucket not found")
		}
		if v := b.Get(witnessKey(hash)); v != nil {
			out = bytes.Clone(v)
		}
		return nil
	})
	return out, err
}
