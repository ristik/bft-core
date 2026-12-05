package configuredprogress

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"

	bolt "go.etcd.io/bbolt"
)

var archiveAuditBucket = []byte("archive-audit")
var archiveAuditCursorKey = []byte("cursor")

// An audit fsync must not hold the journal's write lock while new coverage is committed.
type archiveAuditStorage struct {
	mu     sync.Mutex
	db     *bolt.DB
	closed bool
}

func (s *archiveAuditStorage) open(path string) (*bolt.DB, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, bolt.ErrDatabaseNotOpen
	}
	if s.db != nil {
		return s.db, nil
	}
	if info, err := os.Lstat(path); err == nil && !info.Mode().IsRegular() {
		return nil, ErrSettings
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	db, err := bolt.Open(path, 0o600, &bolt.Options{Timeout: 100 * time.Millisecond})
	if err != nil {
		return nil, err
	}
	if err := syncDirectory(filepath.Dir(path)); err != nil {
		return nil, errors.Join(err, db.Close())
	}
	s.db = db
	return db, nil
}

func (s *archiveAuditStorage) close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	if s.db == nil {
		return nil
	}
	return s.db.Close()
}

// ArchiveAuditProgress is local bookkeeping for an ascending sweep. End is fixed for the
// sweep so that a growing frontier cannot prevent revisiting earlier promises.
type ArchiveAuditProgress struct {
	Through, End   uint64
	TrackingSince  time.Time
	NextVerifiedAt time.Time
	base           CoverageBase
	needsSave      bool
	reset          bool
}

// ReadArchiveAudit reads the cursor and the last audit time of the next promise.
// The supplied snapshot is a verified frontier read. A concurrent audit may be ahead of it.
func (s *Store) ReadArchiveAudit(f FrontierSnapshot, now time.Time) (ArchiveAuditProgress, error) {
	if f.Anchor == nil || f.CoverageBase == nil || f.Anchor.Height <= f.CoverageBase.Height {
		return ArchiveAuditProgress{}, nil
	}
	base, tip := f.CoverageBase.Height, f.Anchor.Height
	out := ArchiveAuditProgress{Through: base, End: tip, TrackingSince: now, base: *f.CoverageBase, needsSave: true}
	db, err := s.audit.open(s.db.Path() + ".archive-audit")
	if err != nil {
		return out, err
	}
	err = db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(archiveAuditBucket)
		if b == nil {
			return nil
		}
		raw := b.Get(archiveAuditCursorKey)
		if len(raw) != 64 {
			return ErrUntrusted
		}
		through, end := binary.BigEndian.Uint64(raw[:8]), binary.BigEndian.Uint64(raw[8:16])
		coverHeight := binary.BigEndian.Uint64(raw[24:32])
		if coverHeight != out.base.Height || [32]byte(raw[32:]) != out.base.Hash {
			out.reset = true
			return nil
		}
		if through < base || through > end {
			return ErrUntrusted
		}
		if end > tip {
			out = ArchiveAuditProgress{} // this caller saw an older frontier snapshot
			return nil
		}
		out.TrackingSince = time.Unix(int64(binary.BigEndian.Uint64(raw[16:])), 0)
		if through < end {
			out.Through, out.End, out.needsSave = through, end, false
		}
		if verified := b.Get(auditHeightKey(out.Through + 1)); verified != nil {
			if len(verified) != 8 {
				return ErrUntrusted
			}
			out.NextVerifiedAt = time.Unix(int64(binary.BigEndian.Uint64(verified)), 0)
		}
		return nil
	})
	return out, err
}

// SaveArchiveAudit atomically records the contiguous prefix checked in one pass. It never
// changes coverage or pruning state. Checks interrupted before verification can be retried.
func (s *Store) SaveArchiveAudit(state ArchiveAuditProgress, checkedThrough uint64, now time.Time) error {
	if state.End == 0 || checkedThrough < state.Through || checkedThrough > state.End {
		return ErrSettings
	}
	if !state.needsSave && checkedThrough == state.Through {
		return nil
	}
	db, err := s.audit.open(s.db.Path() + ".archive-audit")
	if err != nil {
		return err
	}
	return db.Update(func(tx *bolt.Tx) error {
		if state.reset {
			if err := tx.DeleteBucket(archiveAuditBucket); err != nil {
				return err
			}
		}
		b, err := tx.CreateBucketIfNotExists(archiveAuditBucket)
		if err != nil {
			return err
		}
		stamp := binary.BigEndian.AppendUint64(nil, uint64(now.Unix()))
		for height := state.Through; height < checkedThrough; height++ {
			if err := b.Put(auditHeightKey(height+1), stamp); err != nil {
				return err
			}
		}
		cursor := binary.BigEndian.AppendUint64(nil, checkedThrough)
		cursor = binary.BigEndian.AppendUint64(cursor, state.End)
		cursor = binary.BigEndian.AppendUint64(cursor, uint64(state.TrackingSince.Unix()))
		cursor = binary.BigEndian.AppendUint64(cursor, state.base.Height)
		cursor = append(cursor, state.base.Hash[:]...)
		return b.Put(archiveAuditCursorKey, cursor)
	})
}

func auditHeightKey(height uint64) []byte {
	return binary.BigEndian.AppendUint64([]byte{'h'}, height)
}
