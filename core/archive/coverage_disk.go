package archive

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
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
	return lockCoverageContext(context.Background(), dir, exclusive)
}

func lockCoverageContext(ctx context.Context, dir string, exclusive bool) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f, err := os.Open(dir)
	if err != nil {
		return nil, err
	}
	mode := unix.LOCK_SH
	if exclusive {
		mode = unix.LOCK_EX
	}
	if ctx.Done() != nil {
		mode |= unix.LOCK_NB
	}
	for {
		err = unix.Flock(int(f.Fd()), mode)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if !errors.Is(err, unix.EWOULDBLOCK) || ctx.Done() == nil {
			break
		}
		select {
		case <-ctx.Done():
			_ = f.Close()
			return nil, ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return func() { _ = f.Close() }, nil
}

type archiveStamp struct {
	hash   [32]byte
	legacy bool
}

// coverageStamp detects a copied archive or an unindexed change to the set of
// immutable records. Packed records change their fan-out directory on removal.
// A legacy record's manifest and chunks live one level below the root, so those
// directories must also contribute to the stamp until packed migration removes them.
func coverageStamp(ctx context.Context, dir string, checkLegacy bool) (archiveStamp, error) {
	var stamp archiveStamp
	h := sha256.New()
	add := func(path string) error {
		if err := ctx.Err(); err != nil {
			return err
		}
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
		return stamp, err
	}
	root := filepath.Join(dir, recordDir)
	if err := add(root); err != nil {
		return stamp, err
	}
	for i := 0; i < 256; i++ {
		if err := add(filepath.Join(root, fmt.Sprintf("%02x", i))); err != nil {
			return stamp, err
		}
	}
	if checkLegacy {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return stamp, err
		}
		for _, entry := range entries {
			if err := ctx.Err(); err != nil {
				return stamp, err
			}
			if !entry.IsDir() || !recordName(entry.Name(), false) {
				continue
			}
			stamp.legacy = true
			_, _ = h.Write([]byte(entry.Name()))
			if err := add(filepath.Join(dir, entry.Name())); err != nil {
				return stamp, err
			}
		}
	}
	stamp.hash = [32]byte(h.Sum(nil))
	return stamp, nil
}

func openCoverage(path string, readOnly bool) (*bolt.DB, error) {
	return bolt.Open(path, 0600, &bolt.Options{ReadOnly: readOnly, Timeout: time.Second})
}

type coverageWrite struct {
	db       *bolt.DB
	summary  coverageSummary
	coverage Coverage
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
	stamp, err := coverageStamp(context.Background(), dir, false)
	if err != nil {
		return err
	}
	w.summary.Stamp = stamp.hash
	return w.db.Update(func(tx *bolt.Tx) error {
		if err := w.coverage.update(tx, &w.summary, items); err != nil {
			return err
		}
		return writeCoverageSummary(tx, w.summary)
	})
}

// beginCoverageWrite runs with the directory lock and Store mutex held. The
// dirty bit is durable before changing a record name. A crash or failed sync
// leaves the index unusable until rebuilt, never clean with an unindexed write.
func (s *Store) beginCoverageWrite() (*coverageWrite, error) {
	if s.coverage.DecodeHeader == nil {
		return nil, nil
	}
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
		stamp, err := coverageStamp(context.Background(), s.dir, false)
		if err != nil {
			_ = db.Close()
			return nil, err
		}
		writeErr := db.Update(func(tx *bolt.Tx) error {
			if err := makeCoverageBuckets(tx); err != nil {
				return err
			}
			return writeCoverageSummary(tx, coverageSummary{Version: coverageVersion, Stamp: stamp.hash})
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
	db, err := openCoverage(path, false)
	if err != nil {
		if errors.Is(err, bolt.ErrInvalid) || errors.Is(err, bolt.ErrChecksum) || errors.Is(err, bolt.ErrVersionMismatch) {
			return nil, nil // a new seed export will rebuild the acceleration data
		}
		return nil, err
	}
	w := &coverageWrite{db: db, coverage: s.coverage}
	err = db.Update(func(tx *bolt.Tx) error {
		var err error
		w.summary, err = readCoverageSummary(tx)
		if err != nil {
			return err
		}
		// During legacy migration, let changes invalidate the index. Only
		// export traverses the old directories, never a record publication.
		if w.summary.Legacy {
			return ErrHistoryUnknown
		}
		stamp, err := coverageStamp(context.Background(), s.dir, false)
		if err != nil {
			return err
		}
		if stamp.hash != w.summary.Stamp {
			return ErrHistoryUnknown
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

// Read reads the index, positive partial-history mark and exact tip
// record under the same directory lock. Missing, stale or copied index state is
// unknown until the archive is checked at its current location. The index is
// trusted local operator data: hand edits can advertise unavailable history.
// Seed consumers independently authenticate the checkpoint.
func (c Coverage) Read(dir string) (CoverageView, error) {
	return c.ReadRange(context.Background(), dir, 1, math.MaxUint64)
}

// ReadRange uses the same checked view as Read and selects
// the highest-ranked certified record in the inclusive height range.
func (c Coverage) ReadRange(ctx context.Context, dir string, minHeight, maxHeight uint64) (CoverageView, error) {
	return c.read(ctx, dir, minHeight, maxHeight, readNamed)
}

func (c Coverage) read(ctx context.Context, dir string, minHeight, maxHeight uint64, readRecord func(string, Request, bool, string) (*Record, error)) (CoverageView, error) {
	var view CoverageView
	if c.DecodeHeader == nil {
		return view, ErrInvalid
	}
	unlock, err := lockCoverageContext(ctx, dir, false)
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
	return c.indexedView(ctx, dir, db, minHeight, maxHeight, readRecord)
}

func (c Coverage) indexedView(ctx context.Context, dir string, db *bolt.DB, minHeight, maxHeight uint64,
	readRecord func(string, Request, bool, string) (*Record, error)) (CoverageView, error) {
	var view CoverageView
	var s coverageSummary
	var stamp archiveStamp
	var parent string
	if err := db.View(func(tx *bolt.Tx) error {
		var err error
		if s, err = readCoverageSummary(tx); err != nil {
			return err
		}
		stamp, err = coverageStamp(ctx, dir, s.Legacy)
		if err != nil {
			return err
		}
		if stamp.hash != s.Stamp {
			return ErrHistoryUnknown
		}
		if err := s.selectTip(ctx, tx, minHeight, maxHeight); err != nil {
			return err
		}
		parent, err = parentLocation(tx, s)
		return err
	}); err != nil {
		return view, err
	}
	if err := ctx.Err(); err != nil {
		return view, err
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
		return view, coverageReadError("tip", err)
	}
	if err := c.verifyIndexedTip(s, q, rec); err != nil {
		return view, err
	}
	if err := ctx.Err(); err != nil {
		return view, err
	}
	if parent != "" {
		if err := c.checkParent(dir, s.Tip, parent, readRecord); err != nil {
			return view, err
		}
	}
	after, err := coverageStamp(ctx, dir, s.Legacy)
	if err != nil {
		return view, err
	}
	if after != stamp {
		return view, fmt.Errorf("%w: archive changed during the read", ErrHistoryUnknown)
	}
	return CoverageView{Request: q, Record: rec, Height: s.Tip.Height, Missing: s.Missing}, nil
}

// Sample the immediate ancestor of a complete indexed tip. It costs one whole
// record read and catches damage in place even when the directory stamp holds.
func (c Coverage) checkParent(dir string, tip coverageTip, name string, readRecord func(string, Request, bool, string) (*Record, error)) error {
	q, v2, packedErr := StoredRequest(dir, filepath.Join(recordDir, shardOf(name), name))
	if packedErr != nil {
		var legacyErr error
		q, v2, legacyErr = StoredRequest(dir, name)
		if legacyErr != nil {
			if !missingOrMalformed(packedErr) {
				return coverageReadError("parent", packedErr)
			}
			return coverageReadError("parent", legacyErr)
		}
	}
	rec, err := readRecord(dir, q, v2, name)
	if err != nil {
		return coverageReadError("parent", err)
	}
	parent, err := c.describeRecord(q, rec)
	if err != nil || q.BlockHash != tip.Parent || parent.Height != tip.Height-1 || parent.Deploy != tip.Deploy {
		return fmt.Errorf("%w: indexed parent does not match the stored record", ErrHistoryUnknown)
	}
	return nil
}

func coverageReadError(which string, err error) error {
	// A visibly absent or malformed record can be reclassified. An I/O error
	// leaves the on-disk classification unchanged so the next read can retry.
	if missingOrMalformed(err) {
		return fmt.Errorf("%w: reading the indexed %s: %v", ErrHistoryUnknown, which, err)
	}
	return fmt.Errorf("reading the indexed %s: %w", which, err)
}

// Rebuild verifies the immutable records once. It does not hold a lock
// during the scan. Publication takes the lock and refuses a changed source, so
// a slow migration cannot block archive writers or qualify a mixed snapshot.
func (c Coverage) Rebuild(dir string) error {
	return c.RebuildContext(context.Background(), dir)
}

// RebuildContext allows a publication attempt to cancel the rebuild.
func (c Coverage) RebuildContext(ctx context.Context, dir string) error {
	return c.rebuild(ctx, dir, ReadStored)
}

func (c Coverage) rebuild(ctx context.Context, dir string, readStored func(string, string) (Request, *Record, error)) error {
	if c.DecodeHeader == nil {
		return ErrInvalid
	}
	stamp, err := startCoverageRebuild(ctx, dir)
	if err != nil {
		return err
	}
	path := coveragePath(dir)
	tmpPath, err := c.buildFile(ctx, dir, filepath.Dir(path), stamp, readStored)
	if err != nil {
		return err
	}
	defer os.Remove(tmpPath)
	unlock, err := lockCoverageContext(ctx, dir, true)
	if err != nil {
		return err
	}
	defer unlock()
	now, err := coverageStamp(ctx, dir, true)
	if err != nil {
		return err
	}
	if now != stamp {
		return fmt.Errorf("%w: archive changed during coverage rebuild", ErrHistoryUnknown)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	return syncDir(filepath.Dir(path))
}

// Scan verifies an unclassified read-only archive with a private
// temporary index and selects the highest-ranked tip in the height range.
func (c Coverage) Scan(ctx context.Context, dir string, minHeight, maxHeight uint64) (CoverageView, error) {
	return c.scan(ctx, dir, minHeight, maxHeight, ReadStored)
}

func (c Coverage) scan(ctx context.Context, dir string, minHeight, maxHeight uint64,
	readStored func(string, string) (Request, *Record, error)) (CoverageView, error) {
	var view CoverageView
	if c.DecodeHeader == nil {
		return view, ErrInvalid
	}
	unlock, err := lockCoverageContext(ctx, dir, false)
	if err != nil {
		return view, err
	}
	defer unlock()
	if view.Partial, err = PartialHistory(dir); err != nil || view.Partial {
		return view, err
	}
	stamp, err := coverageStamp(ctx, dir, true)
	if err != nil {
		return view, err
	}
	path, err := c.buildFile(ctx, dir, "", stamp, readStored)
	if err != nil {
		return view, err
	}
	defer os.Remove(path)
	db, err := openCoverage(path, true)
	if err != nil {
		return view, err
	}
	defer db.Close()
	return c.indexedView(ctx, dir, db, minHeight, maxHeight, readNamed)
}

func (c Coverage) buildFile(ctx context.Context, dir, tempDir string, stamp archiveStamp, readStored func(string, string) (Request, *Record, error)) (string, error) {
	tmp, err := os.CreateTemp(tempDir, "archive-coverage-*")
	if err != nil {
		return "", err
	}
	path := tmp.Name()
	if err = tmp.Close(); err == nil {
		err = c.build(ctx, dir, path, stamp, readStored)
	}
	if err != nil {
		_ = os.Remove(path)
		return "", err
	}
	return path, nil
}

func startCoverageRebuild(ctx context.Context, dir string) (archiveStamp, error) {
	unlock, err := lockCoverageContext(ctx, dir, true)
	if err != nil {
		return archiveStamp{}, err
	}
	defer unlock()
	if err := os.MkdirAll(filepath.Dir(coveragePath(dir)), 0700); err != nil {
		return archiveStamp{}, err
	}
	if err := syncDir(dir); err != nil {
		return archiveStamp{}, err
	}
	return coverageStamp(ctx, dir, true)
}

func (c Coverage) build(ctx context.Context, dir, path string, stamp archiveStamp, readStored func(string, string) (Request, *Record, error)) (err error) {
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
	s := coverageSummary{Version: coverageVersion, Stamp: stamp.hash, Legacy: stamp.legacy}
	err = storedNames(ctx, dir, 1024, func(names []string) error {
		return db.Update(func(tx *bolt.Tx) error {
			for _, name := range names {
				if err := ctx.Err(); err != nil {
					return err
				}
				q, rec, err := readStored(dir, name)
				if err != nil {
					if missingOrMalformed(err) {
						continue
					}
					return fmt.Errorf("reading archive record %s: %w", name, err)
				}
				tip, err := c.indexRecord(tx, q, rec)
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
		if err := ctx.Err(); err != nil {
			return err
		}
		if len(s.Tip.Request) != 0 {
			q, err := DecodeRequest(s.Tip.Request)
			if err != nil {
				return err
			}
			if err := s.extendCoverage(ctx, tx.Bucket(coverageBlocks), q, q.BlockHash, s.Tip.Height, coverageSummary{}); err != nil {
				return err
			}
		}
		return writeCoverageSummary(tx, s)
	}); err != nil {
		return err
	}
	return db.Sync()
}
