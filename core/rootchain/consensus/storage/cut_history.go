package storage

import (
	"bytes"
	"errors"
	"fmt"

	"go.etcd.io/bbolt"
)

// Immutable cut and authorization history lives exclusively in the durable store after a
// projection. The event head, source identity and backfill cursor are mutable
// metadata and continue to be replicated with the recovery boundary.
var cutHistoryPrefixes = [][]byte{keyCut, cutControlPrefix, cutVotePrefix, cutEventPrefix, cutIndexedPrefix, qualityPairPrefix}

func cutHistoryPrefix(key []byte) []byte {
	for _, prefix := range cutHistoryPrefixes {
		if bytes.HasPrefix(key, prefix) {
			return prefix
		}
	}
	return nil
}

// historySnapshot holds the working metadata and, for a split store, a
// consistent durable snapshot. Its values are valid only inside those
// transactions. Offline imports use the same encoding in one file.
type historySnapshot struct {
	local   metadataBucket
	durable *bbolt.Bucket
}

func cutHistoryOf(meta metadataBucket) historySnapshot {
	h := historySnapshot{local: meta}
	if tracked, ok := meta.(trackedMetadata); ok {
		h.durable = tracked.durable
	}
	return h
}

func (h historySnapshot) value(key []byte) ([]byte, error) {
	local := h.local.Get(key)
	if h.durable == nil {
		return local, nil
	}
	durable := h.durable.Get(key)
	if durable == nil {
		return local, nil
	}
	if local != nil && !bytes.Equal(local, durable) {
		return nil, fmt.Errorf("%w: differing immutable history row %x", ErrCutCorrupt, key)
	}
	return durable, nil
}

// walk visits the ordered union of a prefix, starting at start (or strictly
// after it). An identical duplicate is visited once. No callback may mutate
// either bucket or reenter the store while the cursors are live.
func (h historySnapshot) walk(prefix, start []byte, exclusive bool, visit func(key, value []byte) (bool, error)) error {
	c := h.local.Cursor()
	k, v := c.Seek(start)
	if exclusive && bytes.Equal(k, start) {
		k, v = c.Next()
	}
	var other *bbolt.Cursor
	var dk, dv []byte
	if h.durable != nil {
		other = h.durable.Cursor()
		dk, dv = other.Seek(start)
		if exclusive && bytes.Equal(dk, start) {
			dk, dv = other.Next()
		}
	}
	for bytes.HasPrefix(k, prefix) || bytes.HasPrefix(dk, prefix) {
		local := bytes.HasPrefix(k, prefix)
		durable := bytes.HasPrefix(dk, prefix)
		if local && durable {
			switch bytes.Compare(k, dk) {
			case -1:
				durable = false
			case 1:
				local = false
			default:
				if !bytes.Equal(v, dv) {
					return fmt.Errorf("%w: differing immutable history row %x", ErrCutCorrupt, k)
				}
			}
		}
		key, value := k, v
		if durable {
			key, value = dk, dv
		}
		more, err := visit(key, value)
		if err != nil || !more {
			return err
		}
		if local {
			k, v = c.Next()
		}
		if durable {
			dk, dv = other.Next()
		}
	}
	return nil
}

// viewHistory uses the same exclusion as projection and close. In particular
// it cannot open a snapshot between durable installation and replica removal.
func (db BoltDB) viewHistory(read func(historySnapshot) error) error {
	if db.replica != nil {
		db.replica.RLock()
		defer db.replica.RUnlock()
		if db.replica.closed {
			return bbolt.ErrDatabaseNotOpen
		}
	}
	return db.db.View(func(tx *bbolt.Tx) error {
		meta := tx.Bucket(bucketMetadata)
		if meta == nil {
			return errors.New("metadata bucket not found")
		}
		if db.boundary == nil {
			return read(historySnapshot{local: meta})
		}
		return db.boundary.View(func(durable *bbolt.Tx) error {
			boundary := durable.Bucket(bucketMetadata)
			if boundary == nil {
				return errors.New("durable metadata bucket not found")
			}
			return read(historySnapshot{local: meta, durable: boundary})
		})
	})
}

// putExactHistory never replaces an immutable value, including a zero-length
// index entry. Its caller decides whether an identical row should be retained.
func putExactHistory(meta metadataBucket, key, value []byte) error {
	old, err := cutHistoryOf(meta).value(key)
	if err != nil {
		return err
	}
	if old != nil {
		if !bytes.Equal(old, value) {
			return fmt.Errorf("%w: conflicting immutable history row %x", ErrCutCorrupt, key)
		}
		return nil
	}
	return meta.Put(key, value)
}
