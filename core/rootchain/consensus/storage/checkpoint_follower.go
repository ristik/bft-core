package storage

import (
	"bytes"
	"errors"

	"go.etcd.io/bbolt"
)

var checkpointEntryKey = []byte("checkpoint/follower-entry")

// MarkCheckpointFollower permanently disables voting from this store. The
// importer writes the marker in the fresh staging database before constructing
// a consensus manager or installing any blocks.
func (db BoltDB) MarkCheckpointFollower(entry [32]byte) error {
	if entry == ([32]byte{}) {
		return errors.New("missing checkpoint follower entry ID")
	}
	return db.db.Update(func(tx *bbolt.Tx) error {
		meta, blocks := tx.Bucket(bucketMetadata), tx.Bucket(bucketBlocks)
		if meta == nil || blocks == nil {
			return errors.New("missing root storage buckets")
		}
		if old := meta.Get(checkpointEntryKey); old != nil {
			if bytes.Equal(old, entry[:]) {
				return nil
			}
			return errors.New("checkpoint follower entry ID is already bound")
		}
		if key, _ := blocks.Cursor().First(); key != nil {
			return errors.New("checkpoint follower requires a fresh root store")
		}
		return meta.Put(checkpointEntryKey, entry[:])
	})
}

// CheckpointFollowerEntry returns the permanent boundary marker, or zero for
// a store initialized by the usual genesis path.
func (db BoltDB) CheckpointFollowerEntry() (entry [32]byte, err error) {
	err = db.db.View(func(tx *bbolt.Tx) error {
		meta := tx.Bucket(bucketMetadata)
		if meta == nil {
			return errors.New("missing root metadata bucket")
		}
		raw := meta.Get(checkpointEntryKey)
		if raw == nil {
			return nil
		}
		if len(raw) != len(entry) || bytes.Equal(raw, entry[:]) {
			return errors.New("invalid checkpoint follower entry ID")
		}
		copy(entry[:], raw)
		return nil
	})
	return entry, err
}
