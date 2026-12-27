package boltdb

import (
	"errors"
	"fmt"
	"time"

	"github.com/unicitynetwork/bft-go-base/types"

	"github.com/unicitynetwork/bft-core/core/keyvaluedb"
	bolt "go.etcd.io/bbolt"
)

// bucket feature currently not used as it is not compatible with most others key-value database implementations
// use more than one db file instead
const defaultBucket = "default"

type (
	EncodeFn func(v any) ([]byte, error)
	DecodeFn func(data []byte, v any) error

	BoltDB struct {
		db          *bolt.DB
		bucket      []byte
		encoder     EncodeFn
		decoder     DecodeFn
		batchWrites bool
	}
)

var errNotFound = errors.New("db entry not found")

// New creates a new Bolt DB
// todo: add options and make it possible to use other encode/decode methods
func New(dbFile string) (*BoltDB, error) {
	return NewWithBatch(dbFile, false)
}

// NewWithBatch can group concurrent writes in a single synced transaction.
func NewWithBatch(dbFile string, batchWrites bool) (*BoltDB, error) {
	return open(dbFile, batchWrites, false)
}

// NewUnsynced opens a best-effort store. The owner chooses when to call Sync.
func NewUnsynced(dbFile string) (*BoltDB, error) {
	return open(dbFile, false, true)
}

func open(dbFile string, batchWrites, unsynced bool) (*BoltDB, error) {
	db, err := bolt.Open(dbFile, 0600, &bolt.Options{Timeout: 3 * time.Second, NoSync: unsynced, NoGrowSync: unsynced})
	if err != nil {
		return nil, err
	}
	if batchWrites {
		db.MaxBatchDelay = 2 * time.Millisecond
	}
	s := &BoltDB{
		db:          db,
		bucket:      []byte(defaultBucket),
		encoder:     types.Cbor.Marshal,
		decoder:     types.Cbor.Unmarshal,
		batchWrites: batchWrites,
	}
	if err = s.createBuckets(); err != nil {
		return nil, errors.Join(err, db.Close())
	}
	return s, err
}

func (db *BoltDB) Sync() error { return db.db.Sync() }

func (db *BoltDB) Path() string {
	return db.db.Path()
}

func (db *BoltDB) createBuckets() error {
	return db.db.Update(func(tx *bolt.Tx) error {
		_, err := tx.CreateBucketIfNotExists(db.bucket)
		if err != nil {
			return err
		}
		return nil
	})
}

func (db *BoltDB) Read(key []byte, v any) (bool, error) {
	if err := keyvaluedb.CheckKeyAndValue(key, v); err != nil {
		return false, err
	}
	if err := db.db.View(func(tx *bolt.Tx) error {
		data := tx.Bucket(db.bucket).Get(key)
		if data == nil {
			return errNotFound
		}
		return db.decoder(data, v)
	}); err != nil {
		if errors.Is(err, errNotFound) {
			return false, nil
		}
		return true, fmt.Errorf("bolt db read failed, %w", err)
	}
	return true, nil
}

func (db *BoltDB) Write(key []byte, v any) error {
	if err := keyvaluedb.CheckKeyAndValue(key, v); err != nil {
		return err
	}
	b, err := db.encoder(v)
	if err != nil {
		return err
	}
	if err = db.update(func(tx *bolt.Tx) error {
		return tx.Bucket(db.bucket).Put(key, b)
	}); err != nil {
		return fmt.Errorf("bolt db write failed, %w", err)
	}
	return nil
}

func (db *BoltDB) Delete(key []byte) error {
	if err := keyvaluedb.CheckKey(key); err != nil {
		return err
	}
	if err := db.update(func(tx *bolt.Tx) error {
		return tx.Bucket(db.bucket).Delete(key)
	}); err != nil {
		return fmt.Errorf("bolt db delete failed, %w", err)
	}
	return nil
}

func (db *BoltDB) First() keyvaluedb.Iterator {
	it := NewIterator(db.db, db.bucket, db.decoder)
	it.first()
	return it
}

func (db *BoltDB) Last() keyvaluedb.Iterator {
	it := NewIterator(db.db, db.bucket, db.decoder)
	it.last()
	return it
}

func (db *BoltDB) Find(key []byte) keyvaluedb.Iterator {
	it := NewIterator(db.db, db.bucket, db.decoder)
	it.seek(key)
	return it
}

func (db *BoltDB) StartTx() (keyvaluedb.DBTransaction, error) {
	tx, err := NewBoltTx(db.db, db.bucket, db.encoder, db.decoder)
	if err != nil {
		return nil, fmt.Errorf("failed to start Bolt tx, %w", err)
	}
	return tx, nil
}

func (db *BoltDB) Close() error {
	if db.db == nil {
		return nil
	}
	return db.db.Close()
}

// update is used only for callbacks that can be retried if another write in a batch fails.
func (db *BoltDB) update(write func(*bolt.Tx) error) error {
	if db.batchWrites {
		return db.db.Batch(write)
	}
	return db.db.Update(write)
}
