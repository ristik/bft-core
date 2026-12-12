package storage

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/unicitynetwork/bft-go-base/types"
	"go.etcd.io/bbolt"
)

const splitChainVersionBit uint64 = 1 << 62
const rootVersionBits = splitSigningVersionBit | splitChainVersionBit

var (
	keyChainID            = []byte("replicated-chain-id")
	keyBoundarySequence   = []byte("boundary-sequence")
	keyChainSession       = []byte("active-replicated-chain-session")
	keyCleanReplicaHead   = []byte("clean-replica-head")
	bucketBoundaryChanges = []byte("boundary-metadata-changes")
)

// replicaLifecycle excludes writers from the final sync and clean-marker update.
// Store copies share the same admission lock.
type replicaLifecycle struct {
	sync.RWMutex
	closed   bool
	closeErr error
}

func (db BoltDB) updateChain(update func(*bbolt.Tx) error) error {
	if db.replica != nil {
		db.replica.RLock()
		defer db.replica.RUnlock()
		if db.replica.closed {
			return bbolt.ErrDatabaseNotOpen
		}
	}
	return db.db.Update(update)
}

type metadataBucket interface {
	Tx() *bbolt.Tx
	Get([]byte) []byte
	Put([]byte, []byte) error
	Delete([]byte) error
	Cursor() *bbolt.Cursor
}

type trackedMetadata struct {
	*bbolt.Bucket
	changes *bbolt.Bucket
}

func (m trackedMetadata) Put(key, value []byte) error {
	if old := m.Get(key); old != nil && bytes.Equal(old, value) {
		return nil
	}
	if err := m.Bucket.Put(key, value); err != nil {
		return err
	}
	return m.changes.Put(key, []byte{1})
}

func (m trackedMetadata) Delete(key []byte) error {
	if m.Get(key) == nil {
		return nil
	}
	if err := m.changes.Put(key, []byte{1}); err != nil {
		return err
	}
	return m.Bucket.Delete(key)
}

func (db BoltDB) replicaMetadata(tx *bbolt.Tx) (metadataBucket, error) {
	meta := tx.Bucket(bucketMetadata)
	if meta == nil {
		return nil, errors.New("metadata bucket not found")
	}
	if db.boundary == nil {
		return meta, nil
	}
	changes, err := tx.CreateBucketIfNotExists(bucketBoundaryChanges)
	if err != nil {
		return nil, err
	}
	return trackedMetadata{Bucket: meta, changes: changes}, nil
}

func (db BoltDB) updateReplica(update func(*bbolt.Tx, metadataBucket) error) error {
	return db.updateChain(func(tx *bbolt.Tx) error {
		meta, err := db.replicaMetadata(tx)
		if err != nil {
			return err
		}
		return update(tx, meta)
	})
}

func chainPath(path string) string { return path + ".chain" }

func (db *BoltDB) migrateChain() error {
	if _, err := os.Lstat(chainPath(db.db.Path())); !errors.Is(err, os.ErrNotExist) {
		if err != nil {
			return err
		}
		return errors.New("root store is missing the binding for its chain database")
	}
	var id [32]byte
	if _, err := rand.Read(id[:]); err != nil {
		return err
	}
	// Install the durable recovery image before creating or trusting the
	// replica. A crash before creating the replica leaves an ordinary rebuild.
	if err := db.db.Update(func(tx *bbolt.Tx) error {
		meta := tx.Bucket(bucketMetadata)
		version, err := readUint64(meta, keyDbVersion)
		if err != nil {
			return err
		}
		if err := meta.Put(keyChainID, id[:]); err != nil {
			return err
		}
		if err := writeUint64(meta, keyBoundarySequence, 1); err != nil {
			return err
		}
		return writeUint64(meta, keyDbVersion, version|splitChainVersionBit)
	}); err != nil {
		return err
	}
	return db.openChain(splitChainVersionBit, false, 3*time.Second)
}

func (db *BoltDB) openChain(version uint64, readOnly bool, wait time.Duration) error {
	if version&splitChainVersionBit == 0 {
		return nil
	}
	if db.signing == nil {
		return errors.New("replicated root database requires a separate signing database")
	}
	base := db.db
	var id []byte
	var generation uint64
	var recoverReplica bool
	var checkpointHead, cleanHead [sha256.Size]byte
	if err := base.View(func(tx *bbolt.Tx) error {
		meta := tx.Bucket(bucketMetadata)
		id = bytes.Clone(meta.Get(keyChainID))
		recoverReplica = meta.Get(keyChainSession) != nil
		if len(id) != 32 {
			return errors.New("invalid root chain database binding")
		}
		var err error
		generation, err = readUint64(meta, keyBoundarySequence)
		if err != nil {
			return err
		}
		checkpointHead, err = replicaHead(tx.Bucket(bucketBlocks))
		if err != nil {
			return err
		}
		cleanHead = checkpointHead
		if raw := meta.Get(keyCleanReplicaHead); raw != nil {
			if len(raw) != len(cleanHead) {
				return errors.New("invalid clean root replica head")
			}
			copy(cleanHead[:], raw)
		}
		return nil
	}); err != nil {
		return err
	}
	path := chainPath(base.Path())
	var chain *bbolt.DB
	var err error
	if recoverReplica {
		err = errors.New("root did not complete its previous shutdown")
	} else {
		chain, err = openReplica(path, id, generation, cleanHead, readOnly, wait)
	}
	if errors.Is(err, bbolt.ErrTimeout) {
		return err
	}
	if err != nil && !readOnly {
		if err := restoreReplica(base, path); err != nil {
			return fmt.Errorf("restoring the replicated root database: %w", err)
		}
		chain, err = openReplica(path, id, generation, checkpointHead, false, wait)
	}
	if err != nil {
		return fmt.Errorf("open replicated root database: %w", err)
	}
	if !readOnly {
		chain.NoSync, chain.NoGrowSync = true, true
	}
	db.boundary, db.db = base, chain
	db.replica = new(replicaLifecycle)
	return nil
}

func (db *BoltDB) startChainSession() error {
	if db.boundary == nil {
		return nil
	}
	if err := db.boundary.Update(func(tx *bbolt.Tx) error {
		return tx.Bucket(bucketMetadata).Put(keyChainSession, []byte{1})
	}); err != nil {
		return err
	}
	db.chainSession = true
	return nil
}

func (db BoltDB) finishChainSession() error {
	if !db.chainSession {
		return nil
	}
	var head [sha256.Size]byte
	if err := db.db.View(func(tx *bbolt.Tx) error {
		var err error
		head, err = replicaHead(tx.Bucket(bucketBlocks))
		return err
	}); err != nil {
		return err
	}
	if err := db.boundary.Update(func(tx *bbolt.Tx) error {
		meta := tx.Bucket(bucketMetadata)
		if err := meta.Put(keyCleanReplicaHead, head[:]); err != nil {
			return err
		}
		return meta.Delete(keyChainSession)
	}); err != nil {
		return err
	}
	return nil
}

func openReplica(path string, id []byte, generation uint64, expectedHead [sha256.Size]byte, readOnly bool, wait time.Duration) (*bbolt.DB, error) {
	if _, err := os.Stat(path); err != nil {
		return nil, err
	}
	chain, err := bbolt.Open(path, 0600, &bbolt.Options{ReadOnly: readOnly, Timeout: wait})
	if err != nil {
		return nil, err
	}
	err = chain.View(func(tx *bbolt.Tx) error {
		var checkErr error
		for err := range tx.Check() {
			checkErr = errors.Join(checkErr, err)
		}
		if checkErr != nil {
			return checkErr
		}
		meta := tx.Bucket(bucketMetadata)
		if meta == nil || !bytes.Equal(meta.Get(keyChainID), id) {
			return errors.New("replicated database has the wrong root identity")
		}
		got, err := readUint64(meta, keyBoundarySequence)
		if err != nil {
			return err
		}
		if got != generation {
			return errors.New("replicated database does not reflect the last boundary")
		}
		head, err := replicaHead(tx.Bucket(bucketBlocks))
		if err != nil {
			return err
		}
		if head != expectedHead {
			return errors.New("replica committed head differs from its durable checkpoint")
		}
		return nil
	})
	if err != nil {
		return nil, errors.Join(err, chain.Close())
	}
	return chain, nil
}

func replicaHead(blocks *bbolt.Bucket) (head [sha256.Size]byte, err error) {
	if blocks == nil {
		return head, errNoBlocksBucket
	}
	var hasBlocks, hasRoot bool
	if err := blocks.ForEach(func(key, raw []byte) error {
		hasBlocks = true
		var block ExecutedBlock
		if err := types.Cbor.Unmarshal(raw, &block); err != nil {
			return err
		}
		if len(key) != 8 || block.BlockData == nil || binary.BigEndian.Uint64(key) != block.GetRound() {
			return errors.New("replicated root block does not match its stored round")
		}
		if block.CommitQc != nil || isEpochAnchorRoot(&block) {
			head, hasRoot = sha256.Sum256(raw), true
		}
		return nil
	}); err != nil {
		return head, err
	}
	if hasBlocks && !hasRoot {
		return head, errors.New("replicated root database is missing a committed root")
	}
	return head, nil
}

func restoreReplica(base *bbolt.DB, path string) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".root-replica-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	err = base.View(func(tx *bbolt.Tx) error {
		_, err := tx.WriteTo(tmp)
		return err
	})
	if err := errors.Join(err, tmp.Close()); err != nil {
		return err
	}
	// base remains the canonical recovery image if the rename or the new file
	// is lost on an unclean shutdown.
	return os.Rename(tmp.Name(), path)
}

func (db BoltDB) updateRootBoundary(update func(*bbolt.Tx) error) error {
	if db.boundary == nil {
		return db.updateChain(update)
	}
	return db.updateChain(func(current *bbolt.Tx) error {
		if err := update(current); err != nil {
			return err
		}
		return db.projectRootBoundary(current, func(durable *bbolt.Tx) error {
			return updateBoundaryMetadata(current.Bucket(bucketMetadata), durable.Bucket(bucketMetadata))
		})
	})
}

// updateRecordBoundary projects only metadata touched since the last durable
// root. Its index is updated with each ordinary replica transaction, so an
// orderly restart cannot lose pending changes to the queue or record prefix.
func (db BoltDB) updateRecordBoundary(update func(*bbolt.Tx, metadataBucket) error) error {
	return db.updateReplica(func(current *bbolt.Tx, meta metadataBucket) error {
		if err := update(current, meta); err != nil || db.boundary == nil {
			return err
		}
		changes := current.Bucket(bucketBoundaryChanges)
		return db.projectRootBoundary(current, func(durable *bbolt.Tx) error {
			return changes.ForEach(func(key, _ []byte) error {
				return copyBoundaryValue(current, durable, bucketMetadata, key)
			})
		})
	})
}

func (db BoltDB) projectRootBoundary(current *bbolt.Tx, projectMetadata func(*bbolt.Tx) error) error {
	if err := db.recordBoundary(current, func(durable *bbolt.Tx) error {
		if err := copyCommittedRoot(current, durable); err != nil {
			return err
		}
		if err := projectMetadata(durable); err != nil {
			return err
		}
		for _, key := range [][]byte{keyEpochAnchor, replayPositionKey, replayGapHeadKey} {
			if err := copyBoundaryValue(current, durable, bucketSafety, key); err != nil {
				return err
			}
		}
		// A migrated image may still hold a timeout certificate. The root
		// boundary never carries this replica cache forward across an install.
		return durable.Bucket(bucketCertificates).Delete(keyTimeoutCert)
	}); err != nil {
		return err
	}
	if current.Bucket(bucketBoundaryChanges) != nil {
		return current.DeleteBucket(bucketBoundaryChanges)
	}
	return nil
}

func (db BoltDB) updateBoundaryValue(bucket, key []byte, update func(*bbolt.Tx) error) error {
	if db.boundary == nil {
		return db.updateChain(update)
	}
	return db.updateChain(func(current *bbolt.Tx) error {
		if err := update(current); err != nil {
			return err
		}
		return db.recordBoundary(current, func(durable *bbolt.Tx) error {
			return copyBoundaryValue(current, durable, bucket, key)
		})
	})
}

func (db BoltDB) recordBoundary(current *bbolt.Tx, project func(*bbolt.Tx) error) error {
	meta := current.Bucket(bucketMetadata)
	previous, err := readUint64(meta, keyBoundarySequence)
	if err != nil || previous == math.MaxUint64 {
		return errors.Join(errors.New("invalid root boundary sequence"), err)
	}
	if err := writeUint64(meta, keyBoundarySequence, previous+1); err != nil {
		return err
	}
	return db.boundary.Update(func(durable *bbolt.Tx) error {
		actual, err := readUint64(durable.Bucket(bucketMetadata), keyBoundarySequence)
		if err != nil || actual != previous {
			return errors.Join(errors.New("root boundary requires recovery before writing again"), err)
		}
		if err := project(durable); err != nil {
			return err
		}
		// If power is lost before the replicated transaction completes, its
		// stale sequence forces reconstruction from this committed boundary.
		return writeUint64(durable.Bucket(bucketMetadata), keyBoundarySequence, previous+1)
	})
}

func copyBoundaryValue(src, dst *bbolt.Tx, bucket, key []byte) error {
	value := src.Bucket(bucket).Get(key)
	if value == nil {
		return dst.Bucket(bucket).Delete(key)
	}
	return dst.Bucket(bucket).Put(key, value)
}

func updateBoundaryMetadata(current, durable *bbolt.Bucket) error {
	var obsolete [][]byte
	if err := durable.ForEach(func(key, _ []byte) error {
		if !bytes.Equal(key, keyChainSession) && !bytes.Equal(key, keyCleanReplicaHead) && current.Get(key) == nil {
			obsolete = append(obsolete, bytes.Clone(key))
		}
		return nil
	}); err != nil {
		return err
	}
	for _, key := range obsolete {
		if err := durable.Delete(key); err != nil {
			return err
		}
	}
	return current.ForEach(func(key, value []byte) error {
		if bytes.Equal(key, keyChainSession) || bytes.Equal(key, keyCleanReplicaHead) || bytes.Equal(value, durable.Get(key)) {
			return nil
		}
		return durable.Put(key, value)
	})
}

func copyCommittedRoot(src, dst *bbolt.Tx) error {
	if err := dst.DeleteBucket(bucketBlocks); err != nil {
		return err
	}
	out, err := dst.CreateBucket(bucketBlocks)
	if err != nil {
		return err
	}
	blocks := src.Bucket(bucketBlocks).Cursor()
	for key, raw := blocks.Last(); key != nil; key, raw = blocks.Prev() {
		var block ExecutedBlock
		if err := types.Cbor.Unmarshal(raw, &block); err != nil {
			return err
		}
		if block.CommitQc != nil || isEpochAnchorRoot(&block) {
			return out.Put(key, raw)
		}
	}
	return nil
}
