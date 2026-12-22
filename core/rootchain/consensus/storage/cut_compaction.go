package storage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"

	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"go.etcd.io/bbolt"
	"golang.org/x/sys/unix"
)

// Deliberately excluded from rootVersionBits. Both the interning release and
// subsequent normal root writers refuse the durable file while conversion is
// pending. Only the offline converter can clear the bit.
const cutCompactionPendingBit uint64 = 1 << 60

const cutCompactionBatchBytes = 16 << 20

// CutCompactionFile describes one verified compacted image.
type CutCompactionFile struct {
	ResumedInstalled bool   `json:"resumedInstalled"`
	LegacyCuts       uint64 `json:"legacyCuts"`
	ExistingRefs     uint64 `json:"existingRefs"`
	BeforeBytes      int64  `json:"beforeBytes"`
	AfterBytes       int64  `json:"afterBytes"`
	BeforeAllocated  int64  `json:"beforeAllocatedBytes"`
	AfterAllocated   int64  `json:"afterAllocatedBytes"`
}

// CutCompactionReport reports the two independently verified compact images.
type CutCompactionReport struct {
	Durable CutCompactionFile `json:"durable"`
	Replica CutCompactionFile `json:"replica"`
}

// CompactRootCutHistory converts and compacts a cleanly stopped split root on
// the already enabled cut layout. It never writes the signing database. If
// interrupted, rerun with the same path while the root remains stopped. Each
// installed file is independently equivalent to its previous contents; the
// synced pending bit prevents any intervening root startup until both images
// are installed and the original source links have been retired.
func CompactRootCutHistory(ctx context.Context, path string) (CutCompactionReport, error) {
	return compactRootCutHistory(ctx, path, nil)
}

func compactRootCutHistory(ctx context.Context, path string, phase func(string) error) (report CutCompactionReport, err error) {
	dir, name := filepath.Split(path)
	if name == "" || name == "." || name == ".." {
		return report, errors.New("root database path is required")
	}
	if dir == "" {
		dir = "."
	}
	// Resolve the uncleaned parent in filesystem order before constructing
	// the single destination used by lock, source links and replacement.
	parent, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return report, err
	}
	parent, err = filepath.Abs(parent)
	if err != nil {
		return report, err
	}
	path = filepath.Join(parent, name)
	for _, name := range []string{path, chainPath(path), signingPath(path)} {
		if _, err := regularCutFile(name); err != nil {
			return report, err
		}
	}
	// The lock survives atomic replacement of either Bolt file. Never unlink
	// the lock inode (another converter could already be waiting on it).
	fd, err := unix.Open(path+".cut-compaction.lock", unix.O_CREAT|unix.O_RDWR|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return report, err
	}
	lock := os.NewFile(uintptr(fd), path+".cut-compaction.lock")
	defer func() { err = errors.Join(err, lock.Close()) }()
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return report, fmt.Errorf("another cut compaction holds the lock: %w", err)
	}
	const wait = 3 * time.Second
	base, err := bbolt.Open(path, 0600, &bbolt.Options{Timeout: wait, OpenFile: openExistingDatabase})
	if err != nil {
		return report, err
	}
	defer func() { err = errors.Join(err, base.Close()) }()
	var version, boundary uint64
	var id, signer []byte
	var head [sha256.Size]byte
	var anchor *rctypes.EpochAnchor
	if err := base.View(func(tx *bbolt.Tx) error {
		var checkErr error
		for err := range tx.Check() {
			checkErr = errors.Join(checkErr, err)
		}
		if checkErr != nil {
			return checkErr
		}
		meta := tx.Bucket(bucketMetadata)
		if meta == nil || meta.Get(keyChainSession) != nil {
			return errors.New("cut compaction requires a cleanly stopped root store")
		}
		var err error
		version, err = readUint64(meta, keyDbVersion)
		if err != nil {
			return err
		}
		if version&rootVersionBits != rootVersionBits || !supportedDBVersion(version&^(rootVersionBits|cutCompactionPendingBit)) {
			return errors.New("cut compaction requires the enabled split root layout")
		}
		id = bytes.Clone(meta.Get(keyChainID))
		marker := meta.Get(keySigningStore)
		if len(id) != 32 || len(marker) != 33 || marker[0] != signingMigrationDone {
			return errors.New("missing complete root chain or signing binding")
		}
		signer = bytes.Clone(marker[1:])
		boundary, err = readUint64(meta, keyBoundarySequence)
		if err != nil {
			return err
		}
		head, err = replicaHead(tx.Bucket(bucketBlocks))
		if err != nil {
			return err
		}
		if raw := meta.Get(keyCleanReplicaHead); raw != nil {
			if len(raw) != len(head) {
				return errors.New("invalid clean replica head")
			}
			copy(head[:], raw)
		}
		anchor, err = readEpochAnchorTx(tx)
		return err
	}); err != nil {
		return report, err
	}
	// A shared read-only lock refuses a concurrent signing writer, without
	// opening the normal anchor repair path or writing any signing bytes.
	signing, err := bbolt.Open(signingPath(path), 0400, &bbolt.Options{ReadOnly: true, Timeout: wait, OpenFile: openExistingDatabase})
	if err != nil {
		return report, err
	}
	defer func() { err = errors.Join(err, signing.Close()) }()
	if err := signing.View(func(tx *bbolt.Tx) error {
		if err := checkSigningBinding(tx, signer); err != nil {
			return err
		}
		signed, err := readEpochAnchorTx(tx)
		if err != nil {
			return err
		}
		if !(anchor == nil && signed == nil) && !sameEpochAnchor(anchor, signed) {
			return errors.New("root and signing database anchors differ; recover before compaction")
		}
		return nil
	}); err != nil {
		return report, err
	}
	replica, err := openReplica(base, id, boundary, head, false, wait)
	if err != nil {
		return report, fmt.Errorf("clean replica required: %w", err)
	}
	defer func() { err = errors.Join(err, replica.Close()) }()
	if err := replica.View(func(tx *bbolt.Tx) error {
		v, err := readUint64(tx.Bucket(bucketMetadata), keyDbVersion)
		if err != nil {
			return err
		}
		if v != version&^cutCompactionPendingBit {
			return errors.New("replica and durable layout versions differ")
		}
		return nil
	}); err != nil {
		return report, err
	}

	files := []*bbolt.DB{replica, base}
	pending := version&cutCompactionPendingBit != 0
	// The names are reserved only after the durable pending marker. On a
	// normal open stale sidecars must never be treated as resumable sources.
	var required uint64 = 128 << 20
	for _, file := range files {
		info, err := regularCutFile(file.Path())
		if err != nil {
			return report, err
		}
		required += uint64(info.Size())
		for _, suffix := range []string{".cut-source", ".cut-new"} {
			_, err := regularCutFile(file.Path() + suffix)
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil {
				return report, err
			}
			if !pending {
				return report, fmt.Errorf("unexpected compaction sidecar %s", file.Path()+suffix)
			}
			if suffix == ".cut-new" {
				if err := os.Remove(file.Path() + suffix); err != nil {
					return report, err
				}
			}
		}
	}
	var fs unix.Statfs_t
	if err := unix.Statfs(parent, &fs); err != nil {
		return report, err
	}
	if uint64(fs.Bavail)*uint64(fs.Bsize) < required {
		return report, fmt.Errorf("cut compaction requires at least %d available bytes for compact candidates", required)
	}
	if err := ctx.Err(); err != nil {
		return report, err
	}
	if !pending {
		version |= cutCompactionPendingBit
		if err := base.Update(func(tx *bbolt.Tx) error {
			return writeUint64(tx.Bucket(bucketMetadata), keyDbVersion, version)
		}); err != nil {
			return report, err
		}
	}
	// On resume the current filenames each name either the original or a
	// verified atomically installed compact image. Re-copy from those current
	// files, never select a saved older snapshot for signing.
	if phase != nil {
		if err := phase("pending"); err != nil {
			return report, err
		}
	}
	for _, file := range files {
		backup := file.Path() + ".cut-source"
		if _, err := regularCutFile(backup); errors.Is(err, os.ErrNotExist) {
			if err := os.Link(file.Path(), backup); err != nil {
				return report, err
			}
		} else if err != nil {
			return report, err
		}
	}
	if err := syncCutDirectory(parent); err != nil {
		return report, err
	}
	if phase != nil {
		if err := phase("sources"); err != nil {
			return report, err
		}
	}

	for i, file := range files {
		name, result := "replica", &report.Replica
		if i == 1 {
			name, result = "durable", &report.Durable
		}
		// A different inode identifies a previous atomic installation. Recheck
		// its full logical inventory against the retained original before reusing
		// it, independently of the other file's conversion progress.
		*result, err = recognizeInstalledCutFile(ctx, file)
		if err == nil && !result.ResumedInstalled {
			*result, err = compactCutFile(ctx, file, func() error {
				if phase != nil {
					return phase(name + "-ready")
				}
				return nil
			})
		}
		if err != nil {
			return report, fmt.Errorf("compact %s (rerun while stopped): %w", file.Path(), err)
		}
		if phase != nil {
			if err := phase(name + "-installed"); err != nil {
				return report, err
			}
		}
	}
	// Both replacements have been verified and directory-synced. Keep the
	// pending marker until the source links are removed and their removal is
	// durable. A crash during cleanup is resumable using the installed images.
	if err := ctx.Err(); err != nil {
		return report, err
	}
	for _, file := range files {
		if err := os.Remove(file.Path() + ".cut-source"); err != nil {
			return report, err
		}
	}
	if err := syncCutDirectory(parent); err != nil {
		return report, err
	}
	if phase != nil {
		if err := phase("sources-removed"); err != nil {
			return report, err
		}
	}
	installed := base
	if !report.Durable.ResumedInstalled {
		installed, err = bbolt.Open(path, 0600, &bbolt.Options{Timeout: wait, OpenFile: openExistingDatabase})
		if err != nil {
			return report, err
		}
		defer func() { err = errors.Join(err, installed.Close()) }()
	}
	if err := installed.Update(func(tx *bbolt.Tx) error {
		meta := tx.Bucket(bucketMetadata)
		v, err := readUint64(meta, keyDbVersion)
		if err != nil {
			return err
		}
		if v != version || !bytes.Equal(meta.Get(keyChainID), id) {
			return errors.New("installed durable root differs from pending layout")
		}
		return writeUint64(meta, keyDbVersion, version&^cutCompactionPendingBit)
	}); err != nil {
		return report, err
	}
	return report, nil
}

func regularCutFile(path string) (os.FileInfo, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	return info, nil
}

func syncCutDirectory(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	return errors.Join(dir.Sync(), dir.Close())
}

// A source link is created and synced before either file can be replaced.
// On resume, an installed image must pass the same complete comparison as
// a new candidate before its original source can be retired. A resumed report
// counts the installed references and the original source allocation.
func recognizeInstalledCutFile(ctx context.Context, file *bbolt.DB) (report CutCompactionFile, err error) {
	original, err := regularCutFile(file.Path() + ".cut-source")
	if err != nil {
		return report, err
	}
	current, err := regularCutFile(file.Path())
	if err != nil || os.SameFile(original, current) {
		return report, err
	}
	report.ResumedInstalled = true
	report.BeforeBytes, report.AfterBytes = original.Size(), current.Size()
	report.BeforeAllocated = original.Sys().(*syscall.Stat_t).Blocks * 512
	report.AfterAllocated = current.Sys().(*syscall.Stat_t).Blocks * 512
	source, err := bbolt.Open(file.Path()+".cut-source", 0400, &bbolt.Options{
		ReadOnly: true, Timeout: 3 * time.Second, OpenFile: openExistingDatabase,
	})
	if err != nil {
		return report, err
	}
	defer func() { err = errors.Join(err, source.Close()) }()
	var verified CutCompactionFile
	if err := verifyCompactedCuts(ctx, source, file, &verified); err != nil {
		return report, fmt.Errorf("revalidate installed compact file: %w", err)
	}
	report.ExistingRefs = verified.LegacyCuts + verified.ExistingRefs
	return report, nil
}

func compactCutFile(ctx context.Context, src *bbolt.DB, beforeInstall func() error) (report CutCompactionFile, err error) {
	info, err := regularCutFile(src.Path())
	if err != nil {
		return report, err
	}
	report.BeforeBytes = info.Size()
	report.BeforeAllocated = info.Sys().(*syscall.Stat_t).Blocks * 512
	path := src.Path() + ".cut-new"
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, info.Mode().Perm())
	if err != nil {
		return report, err
	}
	stat := info.Sys().(*syscall.Stat_t)
	if err := errors.Join(f.Chown(int(stat.Uid), int(stat.Gid)), f.Chmod(info.Mode().Perm()), f.Close()); err != nil {
		return report, err
	}
	dst, err := bbolt.Open(path, info.Mode().Perm(), &bbolt.Options{NoSync: true, NoGrowSync: true, FreelistType: bbolt.FreelistMapType})
	if err != nil {
		return report, err
	}
	// The temporary candidate may be discarded on any interruption, even
	// midway through a batch. It cannot replace a store until synced and
	// verified independently against the source.
	if err := copyCompactedCuts(ctx, src, dst); err != nil {
		return report, errors.Join(err, dst.Close())
	}
	if err := dst.Sync(); err != nil {
		return report, errors.Join(err, dst.Close())
	}
	if err := verifyCompactedCuts(ctx, src, dst, &report); err != nil {
		return report, errors.Join(err, dst.Close())
	}
	if err := dst.Close(); err != nil {
		return report, err
	}
	if err := ctx.Err(); err != nil {
		return report, err
	}
	candidate, err := regularCutFile(path)
	if err != nil {
		return report, err
	}
	report.AfterBytes = candidate.Size()
	report.AfterAllocated = candidate.Sys().(*syscall.Stat_t).Blocks * 512
	if err := beforeInstall(); err != nil {
		return report, err
	}
	if err := os.Rename(path, src.Path()); err != nil {
		return report, err
	}
	if err := syncCutDirectory(filepath.Dir(path)); err != nil {
		return report, err
	}
	installed, err := regularCutFile(src.Path())
	if err != nil {
		return report, err
	}
	if !os.SameFile(candidate, installed) {
		return report, errors.New("installed compact file is not the verified candidate")
	}
	return report, nil
}

// Copy the tree into a new Bolt file in bounded transactions, transforming
// only cut values. Bucket names, sequences, empty buckets and every other
// value (including the dirty metadata set) are retained verbatim.
func copyCompactedCuts(ctx context.Context, src, dst *bbolt.DB) (err error) {
	var tx *bbolt.Tx
	var size int
	flush := func() error {
		if tx != nil {
			if err := tx.Commit(); err != nil {
				return err
			}
			tx = nil
		}
		var err error
		tx, err = dst.Begin(true)
		size = 0
		return err
	}
	if err := flush(); err != nil {
		return err
	}
	defer func() {
		if tx != nil {
			_ = tx.Rollback()
		}
	}()
	bucketAt := func(names [][]byte) *bbolt.Bucket {
		b := tx.Bucket(names[0])
		for _, name := range names[1:] {
			b = b.Bucket(name)
		}
		return b
	}
	var copyBucket func([][]byte, *bbolt.Bucket) error
	copyBucket = func(names [][]byte, in *bbolt.Bucket) error {
		var out *bbolt.Bucket
		var err error
		if len(names) == 1 {
			out, err = tx.CreateBucket(names[0])
		} else {
			out, err = bucketAt(names[:len(names)-1]).CreateBucket(names[len(names)-1])
		}
		if err != nil {
			return err
		}
		if err := out.SetSequence(in.Sequence()); err != nil {
			return err
		}
		meta := len(names) == 1 && bytes.Equal(names[0], bucketMetadata)
		if meta {
			// The version key sorts after the cut rows; install it first so
			// internCut can consult the candidate layout during the copy.
			if err := out.Put(keyDbVersion, in.Get(keyDbVersion)); err != nil {
				return err
			}
		}
		return in.ForEach(func(key, raw []byte) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			if size >= cutCompactionBatchBytes {
				if err := flush(); err != nil {
					return err
				}
			}
			if raw == nil {
				return copyBucket(append(names, key), in.Bucket(key))
			}
			size += len(key) + len(raw)
			out := bucketAt(names)
			out.FillPercent = 1
			if meta {
				if bytes.HasPrefix(key, cutControlPrefix) {
					if !bytes.Equal(key, cutControlKey(raw)) {
						return ErrCutCorrupt
					}
					return putCutControl(out, key, raw)
				}
				if bytes.HasPrefix(key, keyCut) && !isInternedCut(raw) {
					var err error
					raw, err = internCut(out, raw)
					if err != nil {
						return err
					}
					if !isInternedCut(raw) {
						return errors.New("cut layout was not enabled in compact candidate")
					}
				}
			}
			return out.Put(key, raw)
		})
	}
	if err := src.View(func(stx *bbolt.Tx) error {
		return stx.ForEach(func(name []byte, in *bbolt.Bucket) error {
			return copyBucket([][]byte{name}, in)
		})
	}); err != nil {
		return err
	}
	err = tx.Commit()
	tx = nil
	return err
}

// Independently walk both files and compare their full logical inventories.
// The only allowed additions are content-addressed dictionary entries. Every
// cut must materialize byte-for-byte, and retain its original control leaf.
func verifyCompactedCuts(ctx context.Context, src, dst *bbolt.DB, report *CutCompactionFile) error {
	return src.View(func(a *bbolt.Tx) error {
		return dst.View(func(b *bbolt.Tx) error {
			var checkErr error
			for err := range b.Check() {
				checkErr = errors.Join(checkErr, err)
			}
			if checkErr != nil {
				return checkErr
			}
			var compare func(*bbolt.Bucket, *bbolt.Bucket, bool) error
			compare = func(x, y *bbolt.Bucket, meta bool) error {
				if y == nil || x.Sequence() != y.Sequence() {
					return errors.New("compact bucket sequence mismatch")
				}
				c := y.Cursor()
				yk, yv := c.First()
				skipBlobs := func(until []byte) error {
					for yk != nil && (until == nil || bytes.Compare(yk, until) < 0) {
						if !meta || yv == nil || !bytes.HasPrefix(yk, cutControlPrefix) || !bytes.Equal(yk, cutControlKey(yv)) {
							return errors.New("unexpected compact key")
						}
						yk, yv = c.Next()
					}
					return nil
				}
				if err := x.ForEach(func(k, v []byte) error {
					if err := ctx.Err(); err != nil {
						return err
					}
					if err := skipBlobs(k); err != nil {
						return err
					}
					if !bytes.Equal(k, yk) || (v == nil) != (yv == nil) {
						return errors.New("compact key mismatch")
					}
					if v == nil {
						if err := compare(x.Bucket(k), y.Bucket(k), false); err != nil {
							return err
						}
					} else if meta && bytes.HasPrefix(k, keyCut) {
						if !isInternedCut(yv) {
							return errors.New("legacy cut remains in compact image")
						}
						original, err := materializeCut(x, v)
						if err != nil {
							return err
						}
						got, err := materializeCut(y, yv)
						if err != nil {
							return err
						}
						if !bytes.Equal(original, got) {
							return errors.New("compact cut bytes differ")
						}
						cut, err := decodeCut(x, v)
						if err != nil {
							return err
						}
						key, err := parseCutKey(k)
						if err != nil {
							return err
						}
						if err := VerifyDurableCut(key, cut); err != nil {
							return err
						}
						if isInternedCut(v) {
							report.ExistingRefs++
						} else {
							report.LegacyCuts++
						}
					} else if !bytes.Equal(v, yv) {
						return errors.New("compact value differs")
					}
					yk, yv = c.Next()
					return nil
				}); err != nil {
					return err
				}
				return skipBlobs(nil)
			}
			count := 0
			if err := a.ForEach(func(name []byte, in *bbolt.Bucket) error {
				count++
				return compare(in, b.Bucket(name), bytes.Equal(name, bucketMetadata))
			}); err != nil {
				return err
			}
			if err := b.ForEach(func(_ []byte, _ *bbolt.Bucket) error { count--; return nil }); err != nil {
				return err
			}
			if count != 0 {
				return errors.New("compact bucket inventory differs")
			}
			return nil
		})
	})
}
