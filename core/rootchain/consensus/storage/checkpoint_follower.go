package storage

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"time"

	"go.etcd.io/bbolt"
)

// Separate storage version keeps binaries predating checkpoint startup from
// opening a follower store and loading their normal signing credentials.
const checkpointFollowerDBVersion = boundDBVersion + 1

var checkpointEntryKey = []byte("checkpoint/follower-entry")

// MarkCheckpointFollower permanently disables voting from this store. The
// importer writes the marker in the fresh staging database before constructing
// a consensus manager or installing any blocks.
func (db BoltDB) MarkCheckpointFollower(entry [32]byte) error {
	return db.updateRootBoundary(func(tx *bbolt.Tx) error { return markCheckpointFollowerTx(tx, entry) })
}

// checkpointImportKey marks an import in progress, with the last epoch whose activation the import installs (the boundary's NextEpoch).
var checkpointImportKey = []byte("checkpoint/import-through")

// ErrCheckpointImportUnfinished refuses to run a store whose checkpoint import did not finish: its anchors up to the boundary were installed as
// the archive's history, which only the finished import vouches for.
var ErrCheckpointImportUnfinished = errors.New("the checkpoint import of this store did not finish: import the boundary again")

// MarkCheckpointImport is MarkCheckpointFollower for the importer, in the same transaction as the mark that an import through epoch through is
// in progress. The import installs the activations of epochs 2..through in order on the fresh store, and each anchor after the first passes
// over an epoch this store never executed: that history is the archive's authenticated replay, not rounds this store owes. While the mark
// stands, an anchor install up to that epoch owes nothing (oweAnchorTx); any later anchor owes what it passes over, as a live one does.
// FinishCheckpointImport removes the mark as the import's last write. A store that still carries it never runs (ConsensusManager.Run), so a
// crash mid-import cannot leave a home that later looks like a live follower with an unowed hole.
func (db BoltDB) MarkCheckpointImport(entry [32]byte, through uint64) error {
	if through < 2 {
		return fmt.Errorf("a checkpoint import installs epoch 2 or later, not through epoch %d", through)
	}
	return db.updateRootBoundary(func(tx *bbolt.Tx) error {
		meta := tx.Bucket(bucketMetadata)
		if meta == nil {
			return errors.New("missing root metadata bucket")
		}
		want := binary.BigEndian.AppendUint64(nil, through)
		if old := meta.Get(checkpointImportKey); old != nil {
			if !bytes.Equal(old, want) {
				return errors.New("a checkpoint import through another epoch is in progress on this store")
			}
		} else if meta.Get(checkpointEntryKey) != nil {
			return errors.New("checkpoint follower entry ID is already bound")
		}
		if err := markCheckpointFollowerTx(tx, entry); err != nil {
			return err
		}
		return meta.Put(checkpointImportKey, want)
	})
}

// FinishCheckpointImport removes the import's mark: from here on every anchor install owes what it passes over.
func (db BoltDB) FinishCheckpointImport() error {
	return db.updateRootBoundary(func(tx *bbolt.Tx) error {
		meta := tx.Bucket(bucketMetadata)
		if meta == nil {
			return errors.New("missing root metadata bucket")
		}
		return meta.Delete(checkpointImportKey)
	})
}

// CheckpointImportPending reports the epoch an unfinished checkpoint import installs through, and whether one is unfinished.
func (db BoltDB) CheckpointImportPending() (through uint64, pending bool, err error) {
	err = db.db.View(func(tx *bbolt.Tx) error {
		through, pending, err = checkpointImportTx(tx)
		return err
	})
	return through, pending, err
}

func checkpointImportTx(tx *bbolt.Tx) (uint64, bool, error) {
	meta := tx.Bucket(bucketMetadata)
	if meta == nil {
		return 0, false, nil
	}
	raw := meta.Get(checkpointImportKey)
	if raw == nil {
		return 0, false, nil
	}
	if len(raw) != 8 {
		return 0, false, errors.New("invalid checkpoint import mark")
	}
	return binary.BigEndian.Uint64(raw), true, nil
}

func markCheckpointFollowerTx(tx *bbolt.Tx, entry [32]byte) error {
	if entry == ([32]byte{}) {
		return errors.New("missing checkpoint follower entry ID")
	}
	meta := tx.Bucket(bucketMetadata)
	if meta == nil {
		return errors.New("missing root metadata bucket")
	}
	version, err := readUint64(meta, keyDbVersion)
	if err != nil {
		return err
	}
	version &^= rootVersionBits
	if old := meta.Get(checkpointEntryKey); old != nil || version == checkpointFollowerDBVersion {
		if version == checkpointFollowerDBVersion && bytes.Equal(old, entry[:]) {
			// the same binding again: it stamps nothing, and a follower an older binary bound is refused here as it is at startup
			return replayFormatTx(meta)
		}
		return errors.New("checkpoint follower entry ID is already bound")
	}
	if used, err := signingStateUsed(tx); err != nil {
		return err
	} else if used != "" {
		return errors.New("checkpoint follower requires a fresh root store")
	}
	// The follower is marked with this binary's replay format in the same transaction: a follower store without the mark was started by an
	// older binary, and is refused (replayFormatTx).
	if err := admitForeignReplay(meta); err != nil {
		return err
	}
	if err := meta.Put(checkpointEntryKey, entry[:]); err != nil {
		return err
	}
	return setVersion(tx, checkpointFollowerDBVersion)
}

// CheckpointFollowerEntry returns the permanent boundary marker, or zero for
// a store initialized by the usual genesis path.
func (db BoltDB) CheckpointFollowerEntry() (entry [32]byte, err error) {
	err = db.db.View(func(tx *bbolt.Tx) error {
		meta := tx.Bucket(bucketMetadata)
		if meta == nil {
			return errors.New("missing root metadata bucket")
		}
		version, err := readUint64(meta, keyDbVersion)
		if err != nil {
			return err
		}
		version &^= rootVersionBits
		raw := meta.Get(checkpointEntryKey)
		if raw == nil && version != checkpointFollowerDBVersion {
			return nil
		}
		if (version != checkpointFollowerDBVersion && version != signerTransferredDBVersion) || len(raw) != len(entry) || bytes.Equal(raw, entry[:]) {
			return errors.New("invalid checkpoint follower entry ID")
		}
		copy(entry[:], raw)
		return nil
	})
	return entry, err
}

// ProbeCheckpointFollower reports whether the root store at path is a checkpoint-started store, reading it without a write lock. It
// reports locked when a root process holds the store, and absent when there is no store.
func ProbeCheckpointFollower(path string) (follower, locked bool, err error) {
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		return false, false, nil
	}
	db, err := bbolt.Open(path, 0o600, &bbolt.Options{ReadOnly: true, Timeout: 300 * time.Millisecond})
	if errors.Is(err, bbolt.ErrTimeout) {
		return false, true, nil
	}
	if err != nil {
		return false, false, err
	}
	defer db.Close()
	err = db.View(func(tx *bbolt.Tx) error {
		if meta := tx.Bucket(bucketMetadata); meta != nil {
			follower = meta.Get(checkpointEntryKey) != nil
		}
		return nil
	})
	return follower, false, err
}
