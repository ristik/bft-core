package storage

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"go.etcd.io/bbolt"

	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
)

const splitSigningVersionBit uint64 = 1 << 63

const (
	signingMigrationPending byte = 1
	signingMigrationDone    byte = 2
)

var keySigningStore = []byte("signing-store")

// OpenRootBoltStorage opens the root and moves its local signing state to a
// separate database. NewBoltStorage can still create an offline import and
// always opens the signing database of an existing split store.
func OpenRootBoltStorage(path string) (BoltDB, error) {
	return openRootBoltStorage(path, nil)
}

func openRootBoltStorage(path string, retainedSigningID []byte) (BoltDB, error) {
	db, err := newBoltStorage(path, retainedSigningID)
	if err != nil {
		return BoltDB{}, err
	}
	if err := db.CheckReplayFormat(); err != nil {
		return BoltDB{}, errors.Join(err, db.Close())
	}
	if db.signing == nil {
		if err := db.migrateSigning(); err != nil {
			return BoltDB{}, errors.Join(err, db.Close())
		}
	}
	return db, nil
}

// RootDurability selects whether signing writes may be grouped. Signing and recovery
// databases always commit with sync enabled.
type RootDurability struct {
	BatchSigningWrites bool
	// RetainedSigningID requires the original store bound to this signer.
	// Its files must already exist and the signing binding must be complete.
	RetainedSigningID []byte
}

// OpenRootBoltStorageWithDurability opens a production writer with a
// discardable chain database and its separate signing and boundary stores.
func OpenRootBoltStorageWithDurability(path string, durability RootDurability) (BoltDB, error) {
	db, err := openRootBoltStorage(path, durability.RetainedSigningID)
	if err != nil {
		return BoltDB{}, err
	}
	if db.boundary == nil {
		if err := db.migrateChain(); err != nil {
			return BoltDB{}, errors.Join(err, db.Close())
		}
	}
	if err := db.startChainSession(); err != nil {
		return BoltDB{}, errors.Join(err, db.Close())
	}
	if durability.BatchSigningWrites {
		db.batchSigning = true
		db.signing.MaxBatchDelay = 2 * time.Millisecond
	}
	return db, nil
}

func (db BoltDB) signingDB() *bbolt.DB {
	if db.signing != nil {
		return db.signing
	}
	return db.db
}

// updateSigning applies retryable signing writes in a synced group when enabled.
func (db BoltDB) updateSigning(update func(*bbolt.Tx) error) error {
	if db.batchSigning {
		return db.signing.Batch(update)
	}
	return db.signingDB().Update(update)
}

func signingPath(path string) string { return path + ".signing" }

func checkUnboundSigningFile(path string) error {
	if _, err := os.Lstat(signingPath(path)); !errors.Is(err, os.ErrNotExist) {
		if err != nil {
			return err
		}
		return errors.New("root database has no binding to the existing signing database")
	}
	return nil
}

func openExistingDatabase(path string, flags int, mode os.FileMode) (*os.File, error) {
	f, err := os.OpenFile(path, flags&^os.O_CREATE, mode)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err == nil && (!info.Mode().IsRegular() || info.Size() == 0) {
		err = errors.New("retained database must be an existing nonempty regular file")
	}
	if err != nil {
		return nil, errors.Join(err, f.Close())
	}
	return f, nil
}

func (db BoltDB) requireRetainedSigningID(version uint64, expected []byte) error {
	if version&splitSigningVersionBit == 0 {
		return errors.New("retained root store has no bound signing database")
	}
	return db.db.View(func(tx *bbolt.Tx) error {
		meta := tx.Bucket(bucketMetadata)
		if meta == nil {
			return errors.New("retained root store has no metadata bucket")
		}
		marker := meta.Get(keySigningStore)
		if len(marker) != 33 || marker[0] != signingMigrationDone || !bytes.Equal(marker[1:], expected) {
			return errors.New("retained root store does not have the original completed signing-store binding")
		}
		return nil
	})
}

// OpenRetainedSigningReadOnly inspects the authoritative files without opening
// the disposable chain replica or repairing any interrupted writer transition.
func OpenRetainedSigningReadOnly(path string, id []byte) (BoltDB, error) {
	const wait = 3 * time.Second
	db, version, err := openBoltMainReadOnly(path, wait)
	if err != nil {
		return BoltDB{}, err
	}
	if err := db.requireRetainedSigningID(version, id); err != nil {
		return BoltDB{}, errors.Join(err, db.Close())
	}
	db.signing, err = bbolt.Open(signingPath(path), 0600, &bbolt.Options{ReadOnly: true, Timeout: wait, OpenFile: openWithSigningExtent})
	if err != nil {
		return BoltDB{}, errors.Join(err, db.Close())
	}
	if err := db.signing.View(func(tx *bbolt.Tx) error { return checkSigningBinding(tx, id) }); err != nil {
		return BoltDB{}, errors.Join(err, db.Close())
	}
	return db, nil
}

func (db *BoltDB) openSigning(version uint64, readOnly bool, wait time.Duration) error {
	if version&splitSigningVersionBit == 0 {
		return checkUnboundSigningFile(db.db.Path())
	}
	var marker []byte
	if err := db.db.View(func(tx *bbolt.Tx) error {
		meta := tx.Bucket(bucketMetadata)
		if meta == nil {
			return errors.New("missing root metadata bucket")
		}
		marker = bytes.Clone(meta.Get(keySigningStore))
		return nil
	}); err != nil {
		return err
	}
	if len(marker) != 33 {
		return errors.New("invalid root signing database binding")
	}
	switch marker[0] {
	case signingMigrationPending:
		if readOnly {
			return errors.New("root signing database migration was interrupted")
		}
		return db.finishSigningMigration(marker)
	case signingMigrationDone:
		return db.openBoundSigning(marker[1:], readOnly, wait)
	default:
		return errors.New("unknown root signing database binding")
	}
}

func (db *BoltDB) migrateSigning() error {
	marker := make([]byte, 33)
	marker[0] = signingMigrationPending
	if _, err := rand.Read(marker[1:]); err != nil {
		return err
	}
	// Freeze the copy source and fence out older executables before the
	// sidecar can become authoritative.
	if err := db.db.Update(func(tx *bbolt.Tx) error { return setSigningMigration(tx, marker) }); err != nil {
		return err
	}
	return db.finishSigningMigration(marker)
}

func setSigningMigration(tx *bbolt.Tx, marker []byte) error {
	meta := tx.Bucket(bucketMetadata)
	version, err := readUint64(meta, keyDbVersion)
	if err != nil {
		return err
	}
	if err := meta.Put(keySigningStore, marker); err != nil {
		return err
	}
	return writeUint64(meta, keyDbVersion, version|splitSigningVersionBit)
}

func copySigningStore(src, dst *bbolt.Tx, id []byte) error {
	if dst.Bucket(bucketMetadata) != nil {
		return checkSigningBinding(dst, id)
	}
	for _, name := range [][]byte{bucketSafety, bucketVotes, bucketDecisions, bucketMetadata} {
		if err := copySigningBucket(src, dst, name); err != nil {
			return err
		}
	}
	return dst.Bucket(bucketMetadata).Put(keySigningStore, id)
}

// A canonical signing file may be newer than the pending source marker.
// Never rebuild it from that marker. Only the private initialization file
// can be discarded under the source lock.
func pendingSigningDestination(path string) (string, error) {
	info, err := os.Lstat(path)
	if err == nil {
		if !info.Mode().IsRegular() {
			return "", errors.New("pending root signing database is not a regular file")
		}
		return path, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	tmp := path + ".init"
	return tmp, discardSigningInit(tmp)
}

func discardSigningInit(path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.New("pending root signing temporary file is not regular")
	}
	return os.Remove(path)
}

func (db *BoltDB) finishSigningMigration(marker []byte) (err error) {
	path := signingPath(db.db.Path())
	destination, err := pendingSigningDestination(path)
	if err != nil {
		return err
	}
	options := &bbolt.Options{Timeout: 3 * time.Second}
	if destination == path {
		// Validate the existing file and binding read-only before any
		// writable open. Even an initialized but unbound file is refused.
		check, err := bbolt.Open(path, 0600, &bbolt.Options{ReadOnly: true, Timeout: options.Timeout, OpenFile: openWithSigningExtent})
		if err != nil {
			return fmt.Errorf("open pending root signing database: %w", err)
		}
		if err := errors.Join(check.View(func(tx *bbolt.Tx) error { return checkSigningBinding(tx, marker[1:]) }), check.Close()); err != nil {
			return err
		}
		options.OpenFile = openWithSigningExtent
	} else {
		defer os.Remove(destination)
	}
	signing, err := bbolt.Open(destination, 0600, options)
	if err != nil {
		return fmt.Errorf("open root signing database: %w", err)
	}
	defer func() {
		if err != nil && signing != nil {
			_ = signing.Close()
		}
	}()
	if destination != path {
		if err := db.db.View(func(src *bbolt.Tx) error {
			return signing.Update(func(dst *bbolt.Tx) error { return copySigningStore(src, dst, marker[1:]) })
		}); err != nil {
			return fmt.Errorf("copy root signing database: %w", err)
		}
		if err := signing.Close(); err != nil {
			return err
		}
		signing = nil
		// Link installs the complete synced image atomically and refuses
		// an existing canonical name, even if it appeared after inspection.
		if err := os.Link(destination, path); err != nil {
			return err
		}
		options.OpenFile = openWithSigningExtent
		signing, err = bbolt.Open(path, 0600, options)
		if err != nil {
			return fmt.Errorf("reopen root signing database: %w", err)
		}
	}
	if err := signing.View(func(tx *bbolt.Tx) error { return checkSigningBinding(tx, marker[1:]) }); err != nil {
		return err
	}
	// If a crash followed the link, the two names refer to the same
	// verified file. Removing the private name cannot remove the canonical
	// name. Sync the directory before making the binding authoritative.
	if err := discardSigningInit(path + ".init"); err != nil {
		return err
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	if err := errors.Join(dir.Sync(), dir.Close()); err != nil {
		return err
	}
	marker[0] = signingMigrationDone
	if err := db.db.Update(func(tx *bbolt.Tx) error {
		return tx.Bucket(bucketMetadata).Put(keySigningStore, marker)
	}); err != nil {
		return err
	}
	db.signing = signing
	return nil
}

func copySigningBucket(src, dst *bbolt.Tx, name []byte) error {
	out, err := dst.CreateBucket(name)
	if err != nil {
		return err
	}
	in := src.Bucket(name)
	if in == nil && bytes.Equal(name, bucketDecisions) {
		return nil // legacy stores may never have made a scheme-2 decision
	}
	if in == nil {
		return fmt.Errorf("missing root signing bucket %s", name)
	}
	if bytes.Equal(name, bucketMetadata) {
		for _, key := range [][]byte{keyDbVersion, signerTransferredKey, signerPackageKey, transferredProposalKey} {
			if value := in.Get(key); value != nil {
				if err := out.Put(key, value); err != nil {
					return err
				}
			}
		}
		return nil
	}
	return in.ForEach(out.Put)
}

func checkSigningBinding(tx *bbolt.Tx, id []byte) error {
	meta := tx.Bucket(bucketMetadata)
	if meta == nil || !bytes.Equal(meta.Get(keySigningStore), id) || tx.Bucket(bucketVotes) == nil || tx.Bucket(bucketDecisions) == nil {
		return errors.New("root signing database does not match the root store")
	}
	version, err := readUint64(meta, keyDbVersion)
	if err != nil || version&splitSigningVersionBit == 0 || version&splitChainVersionBit != 0 || !supportedDBVersion(version&^rootVersionBits) {
		return errors.Join(fmt.Errorf("unsupported root signing database version %d", version), err)
	}
	safety := tx.Bucket(bucketSafety)
	if safety == nil {
		return errNoSafetyBucket
	}
	for _, key := range [][]byte{keyHighestQc, keyHighestVoted} {
		if _, err := readUint64(safety, key); err != nil {
			return err
		}
	}
	return nil
}

func (db *BoltDB) openBoundSigning(id []byte, readOnly bool, wait time.Duration) error {
	path := signingPath(db.db.Path())
	if _, err := os.Stat(path); err != nil {
		return fmt.Errorf("root signing database: %w", err)
	}
	signing, err := bbolt.Open(path, 0600, &bbolt.Options{ReadOnly: readOnly, Timeout: wait, OpenFile: openWithSigningExtent})
	if err != nil {
		return err
	}
	if err := signing.View(func(tx *bbolt.Tx) error { return checkSigningBinding(tx, id) }); err != nil {
		return errors.Join(err, signing.Close())
	}
	db.signing = signing
	// A verified anchor is written with the root before updating the signing
	// epoch. A restart can finish this step, but cannot move the signer back.
	anchor, err := db.ReadEpochAnchorSafety()
	if err != nil {
		return err
	}
	var signed *rctypes.EpochAnchor
	if err := signing.View(func(tx *bbolt.Tx) error {
		var err error
		signed, err = readEpochAnchorTx(tx)
		return err
	}); err != nil {
		return err
	}
	if anchor == nil && signed == nil || sameEpochAnchor(anchor, signed) {
		return nil
	}
	if readOnly || anchor == nil {
		return errors.New("root and signing database have different epoch anchors")
	}
	return db.applySigningEpoch(anchor)
}

func (db BoltDB) applySigningEpoch(anchor *rctypes.EpochAnchor) error {
	if db.signing == nil {
		return nil
	}
	if err := db.signing.Update(func(tx *bbolt.Tx) error {
		return installEpochAnchorSafetyTx(tx, anchor)
	}); err != nil {
		return err
	}
	db.voteBlocks.newEpoch()
	db.roundTC.set(nil)
	return nil
}

// keySigningFaults binds the signing database to the record of the confirmed signing conflicts of its key (#1611): the record is a file beside the
// signing database, and this key names the record that belongs to it, so a record that is gone or replaced is noticed and never read as no conflict.
var keySigningFaults = []byte("signing-faults")

// SigningFaultsPath is where the record of the confirmed signing conflicts of the root store at rootPath is kept: beside its signing database, so
// it follows the signing state wherever the store is configured to be, and not any other file of the home.
func SigningFaultsPath(rootPath string) string { return signingPath(rootPath) + "-faults.jsonl" }

// SigningStoreID is the identity that binds the signing database to its root store, nil for a store whose signing state was never split from it.
func (db BoltDB) SigningStoreID() (id []byte, err error) {
	err = db.signingDB().View(func(tx *bbolt.Tx) error {
		meta := tx.Bucket(bucketMetadata)
		if meta == nil {
			return errors.New("missing root signing metadata bucket")
		}
		id = bytes.Clone(meta.Get(keySigningStore))
		return nil
	})
	return id, err
}

// SigningFaultBinding is the identity of the signing conflict record this signing database is bound to, nil when it never recorded a conflict.
func (db BoltDB) SigningFaultBinding() (id []byte, err error) {
	err = db.signingDB().View(func(tx *bbolt.Tx) error {
		meta := tx.Bucket(bucketMetadata)
		if meta == nil {
			return errors.New("missing root signing metadata bucket")
		}
		id = bytes.Clone(meta.Get(keySigningFaults))
		return nil
	})
	return id, err
}

// BindSigningFaults binds the signing database to the signing conflict record id. It is written once: the same id again is a no-op, and another one
// is refused, because the record a signing state is bound to is never replaced.
func (db BoltDB) BindSigningFaults(id []byte) error {
	if len(id) == 0 {
		return errors.New("a signing conflict record binding needs an identity")
	}
	return db.signingDB().Update(func(tx *bbolt.Tx) error {
		meta := tx.Bucket(bucketMetadata)
		if meta == nil {
			return errors.New("missing root signing metadata bucket")
		}
		if bound := meta.Get(keySigningFaults); bound != nil {
			if bytes.Equal(bound, id) {
				return nil
			}
			return fmt.Errorf("the signing database is bound to the signing conflict record %x, not %x", bound, id)
		}
		return meta.Put(keySigningFaults, bytes.Clone(id))
	})
}
