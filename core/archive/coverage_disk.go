package archive

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	bolt "go.etcd.io/bbolt"
	"golang.org/x/sys/unix"
)

const (
	coverageDir  = ".coverage"
	coverageFile = "history.db"
	stagingDir   = ".staging"
)

func coveragePath(dir string) string { return filepath.Join(dir, coverageDir, coverageFile) }

// The directory inode is the lock, so opening a read-only archive needs no
// writable lock file. The lock covers publication, maintenance and indexed reads.
func lockCoverage(dir string, exclusive bool) (func(), error) {
	f, err := os.Open(dir)
	if err != nil {
		return nil, err
	}
	mode := unix.LOCK_SH
	if exclusive {
		mode = unix.LOCK_EX
	}
	for {
		err = unix.Flock(int(f.Fd()), mode)
		if !errors.Is(err, unix.EINTR) {
			break
		}
	}
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return func() { _ = f.Close() }, nil
}

// coverageStamp detects a copied archive or an unindexed change to the set of
// immutable records (including removal by a retention tool). Only the root and
// fixed fan-out are checked; staging and index changes are below their own dirs.
func coverageStamp(dir string) ([32]byte, error) {
	var zero [32]byte
	h := sha256.New()
	add := func(path string) error {
		var st unix.Stat_t
		err := unix.Stat(path, &st)
		if os.IsNotExist(err) {
			_, _ = h.Write([]byte{0})
			return nil
		}
		if err != nil {
			return err
		}
		if st.Mode&unix.S_IFMT != unix.S_IFDIR {
			return ErrHistoryUnknown
		}
		var stamp [49]byte
		stamp[0] = 1
		binary.BigEndian.PutUint64(stamp[1:9], uint64(st.Dev))
		binary.BigEndian.PutUint64(stamp[9:17], st.Ino)
		binary.BigEndian.PutUint64(stamp[17:25], uint64(st.Mtim.Sec))
		binary.BigEndian.PutUint64(stamp[25:33], uint64(st.Mtim.Nsec))
		binary.BigEndian.PutUint64(stamp[33:41], uint64(st.Ctim.Sec))
		binary.BigEndian.PutUint64(stamp[41:], uint64(st.Ctim.Nsec))
		_, _ = h.Write(stamp[:])
		return nil
	}
	if err := add(dir); err != nil {
		return zero, err
	}
	root := filepath.Join(dir, recordDir)
	if err := add(root); err != nil {
		return zero, err
	}
	for i := 0; i < 256; i++ {
		if err := add(filepath.Join(root, fmt.Sprintf("%02x", i))); err != nil {
			return zero, err
		}
	}
	return [32]byte(h.Sum(nil)), nil
}

func openCoverage(path string, readOnly bool) (*bolt.DB, error) {
	return bolt.Open(path, 0600, &bolt.Options{ReadOnly: readOnly, Timeout: time.Second})
}

type coverageWrite struct {
	db      *bolt.DB
	summary coverageSummary
}

func (w *coverageWrite) close() {
	if w != nil {
		_ = w.db.Close()
	}
}

func (w *coverageWrite) finish(dir string, items []staged) error {
	if w == nil {
		return nil
	}
	stamp, err := coverageStamp(dir)
	if err != nil {
		return err
	}
	w.summary.Stamp = stamp
	return w.db.Update(func(tx *bolt.Tx) error {
		if err := updateCoverage(tx, &w.summary, items); err != nil {
			return err
		}
		return writeCoverageSummary(tx, w.summary)
	})
}

// beginCoverageWrite runs with the directory lock and Store mutex held. The
// dirty bit is durable before changing a record name. A crash or failed sync
// leaves the index unusable until rebuilt, never clean with an unindexed write.
func (s *Store) beginCoverageWrite() (*coverageWrite, error) {
	path := coveragePath(s.dir)
	_, err := os.Stat(path)
	switch {
	case err == nil:
	case os.IsNotExist(err):
		if s.coverageLegacy {
			return nil, nil
		}
		if err := StoredNames(s.dir, 1, func([]string) error { return errStopListing }); errors.Is(err, errStopListing) {
			s.coverageLegacy = true // only the rebuild may classify pre-existing records
			return nil, nil
		} else if err != nil {
			return nil, err
		}
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			return nil, err
		}
		db, err := openCoverage(path, false)
		if err != nil {
			return nil, err
		}
		stamp, err := coverageStamp(s.dir)
		if err != nil {
			_ = db.Close()
			return nil, err
		}
		writeErr := db.Update(func(tx *bolt.Tx) error {
			if err := makeCoverageBuckets(tx); err != nil {
				return err
			}
			return writeCoverageSummary(tx, coverageSummary{Version: coverageVersion, Stamp: stamp})
		})
		if err := errors.Join(writeErr, db.Close()); err != nil {
			return nil, err
		}
		if err := errors.Join(syncDir(filepath.Dir(path)), syncDir(s.dir)); err != nil {
			return nil, err
		}
	default:
		return nil, err
	}
	stamp, err := coverageStamp(s.dir)
	if err != nil {
		return nil, err
	}
	db, err := openCoverage(path, false)
	if err != nil {
		if errors.Is(err, bolt.ErrInvalid) || errors.Is(err, bolt.ErrChecksum) || errors.Is(err, bolt.ErrVersionMismatch) {
			return nil, nil // a new seed export will rebuild the acceleration data
		}
		return nil, err
	}
	w := &coverageWrite{db: db}
	err = db.Update(func(tx *bolt.Tx) error {
		var err error
		w.summary, err = readCoverageSummary(tx, stamp)
		if err != nil {
			return err
		}
		return tx.Bucket(coverageMeta).Put(coverageDirty, []byte{1})
	})
	if err != nil {
		w.close()
		if errors.Is(err, ErrHistoryUnknown) {
			return nil, nil
		}
		return nil, err
	}
	return w, nil
}

// ReadCoverage reads the index, positive partial-history mark and exact tip
// record under the same directory lock. Missing, stale or copied index state is
// unknown until RebuildCoverage verifies the archive at its current location.
func ReadCoverage(dir string) (CoverageView, error) {
	return readCoverage(dir, readNamed)
}

func readCoverage(dir string, readRecord func(string, Request, bool, string) (*Record, error)) (CoverageView, error) {
	var view CoverageView
	unlock, err := lockCoverage(dir, false)
	if err != nil {
		return view, err
	}
	defer unlock()
	if view.Partial, err = PartialHistory(dir); err != nil || view.Partial {
		return view, err
	}
	db, err := openCoverage(coveragePath(dir), true)
	if err != nil {
		return view, fmt.Errorf("%w: %v", ErrHistoryUnknown, err)
	}
	defer db.Close()
	stamp, err := coverageStamp(dir)
	if err != nil {
		return view, err
	}
	var s coverageSummary
	if err := db.View(func(tx *bolt.Tx) error {
		var err error
		s, err = readCoverageSummary(tx, stamp)
		return err
	}); err != nil {
		return view, err
	}
	if len(s.Tip.Request) == 0 {
		return view, ErrUnavailable
	}
	q, err := DecodeRequest(s.Tip.Request)
	if err != nil {
		return view, ErrHistoryUnknown
	}
	name, err := location(q, s.Tip.V2)
	if err != nil {
		return view, ErrHistoryUnknown
	}
	rec, err := readRecord(dir, q, s.Tip.V2, name)
	if err != nil {
		return view, fmt.Errorf("%w: reading the indexed tip: %v", ErrHistoryUnknown, err)
	}
	if err := verifyIndexedTip(s, q, rec); err != nil {
		return view, err
	}
	if after, err := coverageStamp(dir); err != nil || after != stamp {
		return view, fmt.Errorf("%w: archive changed during the read", ErrHistoryUnknown)
	}
	return CoverageView{Request: q, Record: rec, Missing: s.Missing}, nil
}

// RebuildCoverage verifies the immutable records once. It does not hold a lock
// during the scan. Publication takes the lock and refuses a changed source, so
// a slow migration cannot block archive writers or qualify a mixed snapshot.
func RebuildCoverage(dir string) error {
	stamp, err := startCoverageRebuild(dir)
	if err != nil {
		return err
	}
	path := coveragePath(dir)
	tmp, err := os.CreateTemp(filepath.Dir(path), "rebuild-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := buildCoverage(dir, tmpPath, stamp); err != nil {
		return err
	}
	unlock, err := lockCoverage(dir, true)
	if err != nil {
		return err
	}
	defer unlock()
	if now, err := coverageStamp(dir); err != nil || now != stamp {
		return fmt.Errorf("%w: archive changed during coverage rebuild", ErrHistoryUnknown)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	return syncDir(filepath.Dir(path))
}

func startCoverageRebuild(dir string) ([32]byte, error) {
	unlock, err := lockCoverage(dir, true)
	if err != nil {
		return [32]byte{}, err
	}
	defer unlock()
	if err := os.MkdirAll(filepath.Dir(coveragePath(dir)), 0700); err != nil {
		return [32]byte{}, err
	}
	if err := syncDir(dir); err != nil {
		return [32]byte{}, err
	}
	return coverageStamp(dir)
}

func buildCoverage(dir, path string, stamp [32]byte) (err error) {
	db, err := openCoverage(path, false)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, db.Close()) }()
	// This file is still private. All data is synced once, before publication.
	db.NoSync = true
	if err := db.Update(makeCoverageBuckets); err != nil {
		return err
	}
	s := coverageSummary{Version: coverageVersion, Stamp: stamp}
	err = StoredNames(dir, 1024, func(names []string) error {
		return db.Update(func(tx *bolt.Tx) error {
			blocks := tx.Bucket(coverageBlocks)
			for _, name := range names {
				q, rec, err := ReadStored(dir, name)
				if err != nil {
					continue
				}
				tip, _, err := indexCoverageRecord(blocks, q, rec)
				if err != nil {
					return err
				}
				if tip.newerThan(s.Tip) {
					s.Tip = tip
				}
			}
			return nil
		})
	})
	if err != nil {
		return err
	}
	if err := db.Update(func(tx *bolt.Tx) error {
		if len(s.Tip.Request) != 0 {
			q, err := DecodeRequest(s.Tip.Request)
			if err != nil {
				return err
			}
			s.extendCoverage(tx.Bucket(coverageBlocks), q, q.BlockHash, s.Tip.Height, coverageSummary{})
		}
		return writeCoverageSummary(tx, s)
	}); err != nil {
		return err
	}
	return db.Sync()
}
