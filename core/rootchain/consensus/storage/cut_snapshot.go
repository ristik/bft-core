package storage

import (
	"errors"
	"os"
	"time"

	"go.etcd.io/bbolt"
)

// OpenCutSnapshot opens a published root-store snapshot without changing it.
// Callers should close the returned database after they have finished reading cuts.
func OpenCutSnapshot(path string) (BoltDB, error) {
	db, err := bbolt.Open(path, 0o400, &bbolt.Options{ReadOnly: true, Timeout: time.Second})
	return BoltDB{db: db}, err
}

// IndependentCutSnapshot is a read-only cut backup checked against a specific live store.
type IndependentCutSnapshot struct {
	reader  BoltDB
	primary *bbolt.DB
}

func (s IndependentCutSnapshot) GetCut(key CutKey) (DurableCut, error) { return s.reader.GetCut(key) }
func (s IndependentCutSnapshot) Close() error                          { return s.reader.Close() }

// ReadbackFor identifies the live database checked when the snapshot was opened.
func (s IndependentCutSnapshot) ReadbackFor(primary BoltDB) bool {
	return s.primary != nil && s.primary == primary.db
}

// OpenIndependentCutSnapshot rejects aliases of the live root store. The operator
// supplies the snapshot from a separate failure domain and retains it while in use.
func (db BoltDB) OpenIndependentCutSnapshot(path string) (IndependentCutSnapshot, error) {
	live, err := os.Stat(db.db.Path())
	if err != nil {
		return IndependentCutSnapshot{}, err
	}
	remote, err := os.Stat(path)
	if err != nil {
		return IndependentCutSnapshot{}, err
	}
	if !remote.Mode().IsRegular() || os.SameFile(live, remote) {
		return IndependentCutSnapshot{}, errors.New("independent cut snapshot must be a separate regular file")
	}
	reader, err := OpenCutSnapshot(path)
	if err != nil {
		return IndependentCutSnapshot{}, err
	}
	return IndependentCutSnapshot{reader: reader, primary: db.db}, nil
}
