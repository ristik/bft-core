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

const (
	maxPendingHistoryKeys  = 1024
	maxPendingHistoryBytes = 16 << 20
)

var (
	keyChainID            = []byte("replicated-chain-id")
	keyBoundarySequence   = []byte("boundary-sequence")
	keyChainSession       = []byte("active-replicated-chain-session")
	keyCleanReplicaHead   = []byte("clean-replica-head")
	keyAnchorRecovery     = []byte("anchor-recovery-window")
	bucketBoundaryChanges = []byte("boundary-metadata-changes")
	// The latest immutable projection receipt is durable-only. It is installed
	// with the boundary, before readback, and checked before any rebuild.
	bucketProjectionReceipt   = []byte("cut-projection-receipt")
	keyProjectionReceiptCount = []byte("cut-projection-receipt-count")
	keyPendingHistoryKeys     = []byte("pending-cut-history-keys")
	keyPendingHistoryBytes    = []byte("pending-cut-history-bytes")
	errReplicaFormat          = errors.New("unsupported root replica format; fresh genesis required")
)

// replicaLifecycle serializes projection, two-store snapshots and the final
// sync and clean-marker update. Store copies share the same admission lock.
type replicaLifecycle struct {
	sync.RWMutex
	closed   bool
	closeErr error
}

func (db BoltDB) updateChain(update func(*bbolt.Tx) error) error {
	if db.replica != nil {
		db.replica.Lock()
		defer db.replica.Unlock()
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
	durable *bbolt.Bucket
}

func pendingHistory(meta *bbolt.Bucket, key []byte) (uint64, error) {
	if meta.Get(key) == nil {
		return 0, nil
	}
	return readUint64(meta, key)
}

func addPendingHistory(meta *bbolt.Bucket, key, value []byte) error {
	count, err := pendingHistory(meta, keyPendingHistoryKeys)
	if err != nil {
		return err
	}
	size, err := pendingHistory(meta, keyPendingHistoryBytes)
	if err != nil {
		return err
	}
	n := uint64(len(key)) + uint64(len(value))
	if count == math.MaxUint64 || size > math.MaxUint64-n {
		return errors.New("pending cut history counter overflow")
	}
	if err := writeUint64(meta, keyPendingHistoryKeys, count+1); err != nil {
		return err
	}
	return writeUint64(meta, keyPendingHistoryBytes, size+n)
}

func historyBoundaryDue(meta *bbolt.Bucket) (bool, error) {
	count, err := pendingHistory(meta, keyPendingHistoryKeys)
	if err != nil {
		return false, err
	}
	size, err := pendingHistory(meta, keyPendingHistoryBytes)
	return count >= maxPendingHistoryKeys || size >= maxPendingHistoryBytes, err
}

func (m trackedMetadata) Put(key, value []byte) error {
	if cutHistoryPrefix(key) != nil {
		old, err := cutHistoryOf(m).value(key)
		if err != nil {
			return err
		}
		if old != nil {
			if !bytes.Equal(old, value) {
				return fmt.Errorf("%w: conflicting immutable history row %x", ErrCutCorrupt, key)
			}
			return nil
		}
		if err := addPendingHistory(m.Bucket, key, value); err != nil {
			return err
		}
	} else if old := m.Get(key); old != nil && bytes.Equal(old, value) {
		return nil
	}
	if err := m.Bucket.Put(key, value); err != nil {
		return err
	}
	return m.changes.Put(key, []byte{1})
}

func (m trackedMetadata) Delete(key []byte) error {
	if cutHistoryPrefix(key) != nil {
		return fmt.Errorf("%w: cannot delete immutable cut history", ErrCutCorrupt)
	}
	if m.Get(key) == nil {
		return nil
	}
	if err := m.changes.Put(key, []byte{1}); err != nil {
		return err
	}
	return m.Bucket.Delete(key)
}

func (db BoltDB) updateReplica(update func(*bbolt.Tx, metadataBucket) error) error {
	return db.updateReplicaAndProject(update, false, false)
}

// WithRecoveryBranch returns a copy scoped to the atomic replay write.
func (db BoltDB) WithRecoveryBranch(branch []*ExecutedBlock) PersistentStore {
	db.recoveryBranch = branch
	return db
}

// Keep the branch in both the active replica and the durable image. A
// crash can reopen either one before the first replayed Add.
func (db BoltDB) writeRecoveryBranch(tx *bbolt.Tx) error {
	for _, b := range db.recoveryBranch {
		data, err := types.Cbor.Marshal(b)
		if err != nil {
			return err
		}
		if err = writeBlockTx(tx, b, data, false); err != nil {
			return err
		}
	}
	return nil
}

func (db BoltDB) updateReplicaAndProject(update func(*bbolt.Tx, metadataBucket) error, boundary, committed bool) error {
	return db.updateChain(func(current *bbolt.Tx) error {
		meta := current.Bucket(bucketMetadata)
		if meta == nil {
			return errors.New("metadata bucket not found")
		}
		if db.boundary == nil {
			if err := update(current, meta); err != nil {
				return err
			}
			if boundary {
				return db.writeRecoveryBranch(current)
			}
			return nil
		}
		changes, err := current.CreateBucketIfNotExists(bucketBoundaryChanges)
		if err != nil {
			return err
		}
		// Close the durable read transaction before opening a durable writer.
		// The replica lifecycle exclusion keeps these views consistent.
		var synced uint64
		if err := db.boundary.View(func(durable *bbolt.Tx) error {
			b := durable.Bucket(bucketMetadata)
			if b == nil {
				return errors.New("durable metadata bucket not found")
			}
			if synced, err = firstBlockRound(durable); err != nil {
				return err
			}
			return update(current, trackedMetadata{Bucket: meta, changes: changes, durable: b})
		}); err != nil {
			return err
		}
		if boundary {
			if err := db.writeRecoveryBranch(current); err != nil {
				return err
			}
		}
		due, err := historyBoundaryDue(meta)
		if err != nil {
			return err
		}
		head, err := firstBlockRound(current)
		if err != nil {
			return err
		}
		due = due || committed && head > synced && (head-synced >= maxUnsyncedRounds || db.voteBlocks.isFull(synced))
		if boundary || due || (committed && meta.Get(keyAnchorRecovery) != nil) {
			return db.projectChangedRoot(current)
		}
		return nil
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
		chain, err = openReplica(base, id, generation, cleanHead, readOnly, wait)
	}
	if errors.Is(err, bbolt.ErrTimeout) || errors.Is(err, errReplicaFormat) {
		return err
	}
	if err != nil && !readOnly {
		generation, err = restoreReplica(base, path)
		if err != nil {
			return fmt.Errorf("restoring the replicated root database: %w", err)
		}
		chain, err = openReplica(base, id, generation, checkpointHead, false, wait)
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
	// Derive the window from the verified local replica on startup as well
	// as during root commits. Older stores may not have its marker yet.
	if err := db.db.Update(func(tx *bbolt.Tx) error {
		blocks := tx.Bucket(bucketBlocks).Cursor()
		for key, raw := blocks.Last(); key != nil; key, raw = blocks.Prev() {
			var block ExecutedBlock
			if err := types.Cbor.Unmarshal(raw, &block); err != nil {
				return err
			}
			if block.CommitQc != nil || isEpochAnchorRoot(&block) {
				// A clean stop can leave the head past the synced one. The
				// votes of this session build on the head it starts from.
				synced, err := db.SyncedRound()
				if err != nil {
					return err
				}
				if block.BlockData.Anchor != nil || block.GetRound() != synced {
					return db.projectChangedRoot(tx)
				}
				break
			}
		}
		return tx.Bucket(bucketMetadata).Delete(keyAnchorRecovery)
	}); err != nil {
		return err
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

func openReplica(base *bbolt.DB, id []byte, generation uint64, expectedHead [sha256.Size]byte, readOnly bool, wait time.Duration) (*bbolt.DB, error) {
	path := chainPath(base.Path())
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
		version, err := readUint64(meta, keyDbVersion)
		if err != nil {
			return err
		}
		if !supportedDBVersion(version&^rootVersionBits) || version&rootVersionBits != rootVersionBits {
			return fmt.Errorf("%w: version %d", errReplicaFormat, version)
		}
		return base.View(func(durable *bbolt.Tx) error {
			v, err := readUint64(durable.Bucket(bucketMetadata), keyDbVersion)
			if err != nil || v != version {
				return errors.Join(errors.New("replica role differs from its durable checkpoint"), err)
			}
			return validateAnchorRecoveryWindow(tx, durable)
		})
	})
	if err != nil {
		return nil, errors.Join(err, chain.Close())
	}
	return chain, nil
}

// A clean head digest does not cover the certified descendants the boundary
// retains. Verify the whole window before startup can project it back.
func validateAnchorRecoveryWindow(replica, durable *bbolt.Tx) error {
	marker := durable.Bucket(bucketMetadata).Get(keyAnchorRecovery)
	if !bytes.Equal(marker, replica.Bucket(bucketMetadata).Get(keyAnchorRecovery)) {
		return errors.New("replica anchor recovery marker differs from its durable checkpoint")
	}
	if marker == nil {
		return nil
	}
	expected := durable.Bucket(bucketBlocks).Cursor()
	key, block := expected.First()
	if key == nil {
		return errors.New("durable anchor recovery window is empty")
	}
	actual := replica.Bucket(bucketBlocks).Cursor()
	for gotKey, gotBlock := actual.Seek(key); gotKey != nil || key != nil; gotKey, gotBlock = actual.Next() {
		if !bytes.Equal(gotKey, key) || !bytes.Equal(gotBlock, block) {
			return errors.New("replica anchor recovery blocks differ from the durable window")
		}
		key, block = expected.Next()
	}
	return nil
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

// Copy small mutable metadata and the recovery window only. Seek over the
// ordered immutable prefixes instead of traversing the full retained history.
func copyReplicaBucket(src, dst *bbolt.Bucket, metadata bool) error {
	if err := dst.SetSequence(src.Sequence()); err != nil {
		return err
	}
	c := src.Cursor()
	for key, value := c.First(); key != nil; {
		if metadata {
			if bytes.Equal(key, keyProjectionReceiptCount) {
				key, value = c.Next()
				continue
			}
			if prefix := cutHistoryPrefix(key); prefix != nil {
				end := bytes.Clone(prefix)
				end[len(end)-1]++ // all history prefixes end in '/'
				key, value = c.Seek(end)
				continue
			}
		}
		if value == nil {
			child, err := dst.CreateBucket(key)
			if err != nil {
				return err
			}
			if err := copyReplicaBucket(src.Bucket(key), child, false); err != nil {
				return err
			}
		} else if err := dst.Put(key, value); err != nil {
			return err
		}
		key, value = c.Next()
	}
	return nil
}

func restoreReplica(base *bbolt.DB, path string) (uint64, error) {
	// The crashed replica may have published events beyond the durable head.
	// Rotate the durable incarnation and sequence together so no surviving
	// old replica can reuse the previous observer cursor.
	var generation uint64
	if err := base.Update(func(tx *bbolt.Tx) error {
		if err := verifyProjectionReceipt(tx); err != nil {
			return err
		}
		meta := tx.Bucket(bucketMetadata)
		var err error
		generation, err = readUint64(meta, keyBoundarySequence)
		if err != nil {
			return err
		}
		if old := meta.Get(cutSourceID); old != nil {
			if len(old) != 16 || generation == math.MaxUint64 {
				return errCutIndex
			}
			var id [16]byte
			if _, err := rand.Read(id[:]); err != nil {
				return err
			}
			if err := meta.Put(cutSourceID, id[:]); err != nil {
				return err
			}
			generation++
			return writeUint64(meta, keyBoundarySequence, generation)
		}
		return nil
	}); err != nil {
		return 0, err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".root-replica-*")
	if err != nil {
		return 0, err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Close(); err != nil {
		return 0, err
	}
	replica, err := bbolt.Open(tmp.Name(), 0600, nil)
	if err != nil {
		return 0, err
	}
	err = base.View(func(src *bbolt.Tx) error {
		return replica.Update(func(dst *bbolt.Tx) error {
			return src.ForEach(func(name []byte, bucket *bbolt.Bucket) error {
				if bytes.Equal(name, bucketProjectionReceipt) {
					return nil
				}
				out, err := dst.CreateBucket(name)
				if err != nil {
					return err
				}
				return copyReplicaBucket(bucket, out, bytes.Equal(name, bucketMetadata))
			})
		})
	})
	if err := errors.Join(err, replica.Close()); err != nil {
		return 0, err
	}
	// base remains the canonical recovery image if the rename or the new file
	// is lost on an unclean shutdown.
	return generation, os.Rename(tmp.Name(), path)
}

func (db BoltDB) updateRootBoundary(update func(*bbolt.Tx, metadataBucket) error) error {
	return db.updateCommittedReplica(update, true)
}

// updateCommittedReplica projects dirty metadata for a record-bearing commit
// and any commit that changes the local anchor recovery window.
func (db BoltDB) updateCommittedReplica(update func(*bbolt.Tx, metadataBucket) error, boundary bool) error {
	return db.updateReplicaAndProject(update, boundary, true)
}

// Retain the local blocks and QCs needed to restart through the first
// successor. A peer can replay that head only from the installed anchor.
func (db BoltDB) writeReplicaBlock(block *ExecutedBlock, write func(*bbolt.Tx) error) error {
	if db.boundary == nil {
		return db.updateChain(write)
	}
	return db.updateChain(func(tx *bbolt.Tx) error {
		if len(block.witnesses) != 0 {
			if _, err := tx.CreateBucketIfNotExists(bucketBoundaryChanges); err != nil {
				return err
			}
		}
		if err := write(tx); err != nil {
			return err
		}
		if tx.Bucket(bucketMetadata).Get(keyAnchorRecovery) == nil {
			return nil
		}
		return db.recordBoundary(tx, func(durable *bbolt.Tx) error {
			for hash := range block.witnesses {
				if err := copyBoundaryValue(tx, durable, bucketMetadata, witnessKey(hash)); err != nil {
					return err
				}
			}
			return copyBoundaryValue(tx, durable, bucketBlocks, binary.BigEndian.AppendUint64(nil, block.GetRound()))
		})
	})
}

func (db BoltDB) projectChangedRoot(current *bbolt.Tx) error {
	changes := current.Bucket(bucketBoundaryChanges)
	if err := db.recordBoundary(current, func(durable *bbolt.Tx) error {
		if err := copyCommittedRoot(current, durable); err != nil {
			return err
		}
		if err := db.writeRecoveryBranch(durable); err != nil {
			return err
		}
		if changes != nil {
			// Write the expected hashes in the same synced commit as the
			// intended bytes. A process that dies before readback cannot
			// lose this expectation or replace its last checked replica.
			var receipt *bbolt.Bucket
			var receiptCount uint64
			if err := changes.ForEach(func(key, _ []byte) error {
				if err := copyBoundaryMetadata(current, durable, key); err != nil {
					return err
				}
				if cutHistoryPrefix(key) == nil {
					return nil
				}
				if receipt == nil {
					if durable.Bucket(bucketProjectionReceipt) != nil {
						if err := durable.DeleteBucket(bucketProjectionReceipt); err != nil {
							return err
						}
					}
					var err error
					receipt, err = durable.CreateBucket(bucketProjectionReceipt)
					if err != nil {
						return err
					}
				}
				receiptCount++
				expected := sha256.Sum256(current.Bucket(bucketMetadata).Get(key))
				return receipt.Put(key, expected[:])
			}); err != nil {
				return err
			}
			// All referenced cuts and control blobs must be present in this
			// transaction before its index entries become authoritative.
			meta := durable.Bucket(bucketMetadata)
			if receipt != nil {
				if err := writeUint64(meta, keyProjectionReceiptCount, receiptCount); err != nil {
					return err
				}
			}
			if err := changes.ForEach(func(key, _ []byte) error {
				return checkProjectedReference(meta, key)
			}); err != nil {
				return err
			}
		}
		if err := copyBoundaryValue(current, durable, bucketMetadata, keyAnchorRecovery); err != nil {
			return err
		}
		for _, key := range [][]byte{keyEpochAnchor, replayPositionKey, replayGapHeadKey} {
			if err := copyBoundaryValue(current, durable, bucketSafety, key); err != nil {
				return err
			}
		}
		return durable.Bucket(bucketCertificates).Delete(keyTimeoutCert)
	}); err != nil {
		return err
	}
	if changes == nil {
		return nil
	}
	// The durable transaction has committed and synced. Read each immutable
	// row back before reclaiming it. On failure the replica transaction aborts
	// and the now-different boundary sequence forces reconstruction.
	meta := current.Bucket(bucketMetadata)
	var reclaim [][]byte
	if err := db.boundary.View(func(tx *bbolt.Tx) error {
		durable := tx.Bucket(bucketMetadata)
		return changes.ForEach(func(key, _ []byte) error {
			if cutHistoryPrefix(key) == nil {
				return nil
			}
			want, got := meta.Get(key), durable.Get(key)
			if want == nil || got == nil || !bytes.Equal(want, got) {
				return fmt.Errorf("%w: projected history readback differs at %x", ErrCutCorrupt, key)
			}
			reclaim = append(reclaim, bytes.Clone(key))
			return nil
		})
	}); err != nil {
		return err
	}
	for _, key := range reclaim {
		// This is an eviction of a verified duplicate, not a durable delete.
		if err := meta.Delete(key); err != nil {
			return err
		}
	}
	if err := meta.Delete(keyPendingHistoryKeys); err != nil {
		return err
	}
	if err := meta.Delete(keyPendingHistoryBytes); err != nil {
		return err
	}
	if db.historyReclaimed != nil {
		db.historyReclaimed(current)
	}
	return current.DeleteBucket(bucketBoundaryChanges)
}

// A failed readback aborts the replica transaction but cannot roll back the
// synced durable transaction. Validate its bounded receipt before rebuilding
// or rotating the source incarnation. Subsequent ordinary boundary commits
// leave the last receipt intact; a new projection can replace it only after
// the previous replica transaction committed (the sequence check enforces
// this). No extra sync or full history scan joins the commit path.
func verifyProjectionReceipt(tx *bbolt.Tx) error {
	receipt := tx.Bucket(bucketProjectionReceipt)
	meta := tx.Bucket(bucketMetadata)
	if receipt == nil && meta.Get(keyProjectionReceiptCount) == nil {
		return nil
	}
	wantCount, err := readUint64(meta, keyProjectionReceiptCount)
	// One imported page may cross the pending cap. Each cut can
	// contribute a blob, cut, two vote references, event and marker.
	if err != nil || receipt == nil || wantCount == 0 || wantCount > maxPendingHistoryKeys+6*MaxCutPage {
		return fmt.Errorf("%w: malformed history projection receipt", ErrCutCorrupt)
	}
	var count uint64
	if err := receipt.ForEach(func(key, expected []byte) error {
		count++
		if count > wantCount || cutHistoryPrefix(key) == nil || len(expected) != sha256.Size {
			return fmt.Errorf("%w: malformed history projection receipt", ErrCutCorrupt)
		}
		value := meta.Get(key)
		actual := sha256.Sum256(value)
		if value == nil || !bytes.Equal(actual[:], expected) {
			return fmt.Errorf("%w: durable projection receipt differs at %x; previous replica retained", ErrCutCorrupt, key)
		}
		return nil
	}); err != nil {
		return err
	}
	if count != wantCount {
		return fmt.Errorf("%w: incomplete history projection receipt", ErrCutCorrupt)
	}
	return nil
}

func copyBoundaryMetadata(src, dst *bbolt.Tx, key []byte) error {
	from, to := src.Bucket(bucketMetadata), dst.Bucket(bucketMetadata)
	raw := from.Get(key)
	if cutHistoryPrefix(key) == nil {
		return copyBoundaryValue(src, dst, bucketMetadata, key)
	}
	if raw == nil {
		return fmt.Errorf("%w: missing pending history row %x", ErrCutCorrupt, key)
	}
	switch {
	case bytes.HasPrefix(key, cutControlPrefix):
		return putCutControl(to, key, raw)
	case bytes.HasPrefix(key, keyCut):
		blobKey, control, err := resolveCutControl(historySnapshot{local: from, durable: to}, raw)
		if err != nil {
			return err
		}
		if err := putCutControl(to, blobKey, control); err != nil {
			return err
		}
	}
	return putExactHistory(to, key, raw)
}

// Validate dependencies of the newly projected rows, without scanning any
// earlier history. The indexed marker and event each reference an exact cut.
func checkProjectedReference(meta *bbolt.Bucket, key []byte) error {
	var ref []byte
	switch {
	case bytes.HasPrefix(key, cutVotePrefix):
		if len(key) != len(cutVotePrefix)+16+len(keyCut)+57 || key[len(key)-1] > 1 {
			return errCutIndex
		}
		ref = key[len(cutVotePrefix)+16 : len(key)-1]
	case bytes.HasPrefix(key, cutEventPrefix):
		if len(key) != len(cutEventPrefix)+8 {
			return errCutIndex
		}
		ref = meta.Get(key)
	case bytes.HasPrefix(key, cutIndexedPrefix):
		ref = key[len(cutIndexedPrefix):]
	default:
		return nil
	}
	if !bytes.HasPrefix(ref, keyCut) {
		return errCutIndex
	}
	if _, err := parseCutKey(ref); err != nil || meta.Get(ref) == nil {
		return errors.Join(errCutIndex, err)
	}
	_, _, err := resolveCutControl(cutHistoryOf(meta), meta.Get(ref))
	return err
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
		if err := writeUint64(durable.Bucket(bucketMetadata), keyBoundarySequence, previous+1); err != nil {
			return err
		}
		if db.boundaryPrepared != nil {
			db.boundaryPrepared(durable)
		}
		return nil
	})
}

func copyBoundaryValue(src, dst *bbolt.Tx, bucket, key []byte) error {
	value := src.Bucket(bucket).Get(key)
	if value == nil {
		return dst.Bucket(bucket).Delete(key)
	}
	return dst.Bucket(bucket).Put(key, value)
}

func copyCommittedRoot(src, dst *bbolt.Tx) error {
	if err := dst.DeleteBucket(bucketBlocks); err != nil {
		return err
	}
	out, err := dst.CreateBucket(bucketBlocks)
	if err != nil {
		return err
	}
	meta := src.Bucket(bucketMetadata)
	blocks := src.Bucket(bucketBlocks).Cursor()
	for key, raw := blocks.Last(); key != nil; key, raw = blocks.Prev() {
		var block ExecutedBlock
		if err := types.Cbor.Unmarshal(raw, &block); err != nil {
			return err
		}
		if block.CommitQc == nil && !isEpochAnchorRoot(&block) {
			continue
		}
		if err := out.Put(key, raw); err != nil {
			return err
		}
		if block.BlockData.Anchor == nil {
			break
		}
		for key, raw = blocks.Next(); key != nil; key, raw = blocks.Next() {
			if err := out.Put(key, raw); err != nil {
				return err
			}
		}
		return meta.Put(keyAnchorRecovery, []byte{1})
	}
	return meta.Delete(keyAnchorRecovery)
}
