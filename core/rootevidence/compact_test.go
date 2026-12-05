package rootevidence_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/core/keyvaluedb"
	"github.com/unicitynetwork/bft-core/core/keyvaluedb/boltdb"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	. "github.com/unicitynetwork/bft-core/core/rootevidence"
)

const compactionCrashExit = 77

// The helper exits without running defers. It leaves the real Bolt databases
// exactly where the compact or materialize transaction stopped.
func TestCompactionCrashHelper(t *testing.T) {
	mode, point, dir := os.Getenv("AGRE_COMPACTION_TEST_MODE"), os.Getenv("AGRE_COMPACTION_TEST_POINT"), os.Getenv("AGRE_COMPACTION_TEST_DIR")
	if mode == "" {
		t.Skip("subprocess only")
	}
	f := newFixture(t)
	root, err := storage.NewBoltStorage(filepath.Join(dir, "root.db"))
	require.NoError(t, err)
	defer root.Close()
	backup, err := root.OpenIndependentCutSnapshot(filepath.Join(dir, "backup.db"))
	require.NoError(t, err)
	defer backup.Close()
	db, err := boltdb.New(filepath.Join(dir, "evidence.db"))
	require.NoError(t, err)
	defer db.Close()
	crash := &compactionCrashDB{KeyValueDB: db, point: point, materialize: mode == "materialize"}
	j, err := NewJournal(crash, 0)
	require.NoError(t, err)
	j.WithCompaction(root, backup)
	if mode == "materialize" {
		j.WithCutReaders(backup)
		_, err := j.Materialize(t.Context())
		require.NoError(t, err)
		t.Fatal("compaction crash point was not reached")
	}
	o := NewObserver(j, f.Store, nil, 0).WithCertificates(root)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	o.Offer(f.Vote(t, "1", 2, 12, true, 1))
	o.Run(ctx)
	t.Fatal("compaction crash point was not reached")
}

type compactionCrashDB struct {
	keyvaluedb.KeyValueDB
	point       string
	materialize bool
}

func (db *compactionCrashDB) StartTx() (keyvaluedb.DBTransaction, error) {
	tx, err := db.KeyValueDB.StartTx()
	if err != nil {
		return tx, err
	}
	return &compactionCrashTx{DBTransaction: tx, point: db.point, materialize: db.materialize}, nil
}

type compactionCrashTx struct {
	keyvaluedb.DBTransaction
	point              string
	materialize, armed bool
}

func (tx *compactionCrashTx) Write(key []byte, value any) error {
	_, full := value.(*SlotRecord)
	if bytes.HasPrefix(key, []byte("s/")) && full == tx.materialize {
		tx.armed = true
		if tx.point == "before-write" {
			os.Exit(compactionCrashExit)
		}
	}
	err := tx.DBTransaction.Write(key, value)
	if err == nil && tx.armed && (tx.point == "after-slot" && bytes.HasPrefix(key, []byte("s/")) ||
		tx.point == "after-account" && bytes.Equal(key, []byte("m/bytes"))) {
		os.Exit(compactionCrashExit)
	}
	return err
}

func (tx *compactionCrashTx) Commit() error {
	err := tx.DBTransaction.Commit()
	if err == nil && tx.armed && tx.point == "after-commit" {
		os.Exit(compactionCrashExit)
	}
	return err
}

func runCompactionCrash(t *testing.T, dir, mode, point string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestCompactionCrashHelper$")
	cmd.Env = append(os.Environ(), "AGRE_COMPACTION_TEST_DIR="+dir, "AGRE_COMPACTION_TEST_MODE="+mode, "AGRE_COMPACTION_TEST_POINT="+point)
	out, err := cmd.CombinedOutput()
	var exited *exec.ExitError
	require.ErrorAs(t, err, &exited, "%s", out)
	require.Equal(t, compactionCrashExit, exited.ExitCode(), "%s", out)
}

func TestCompactionAndMaterializationAcrossCrashes(t *testing.T) {
	for _, point := range []string{"before-write", "after-slot", "after-account", "after-commit"} {
		t.Run(point, func(t *testing.T) {
			f := newFixture(t)
			dir := t.TempDir()
			v := f.Vote(t, "1", 2, 12, true, 1)
			original, err := Observe(v, f.Store)
			require.NoError(t, err)
			cut := evidenceCut(t, 11, certificateFor(v))
			for _, name := range []string{"root.db", "backup.db"} {
				db, err := storage.NewBoltStorage(filepath.Join(dir, name))
				require.NoError(t, err)
				require.NoError(t, db.PutCut(cut))
				require.NoError(t, db.Close())
			}
			open := func() (*boltdb.BoltDB, *Journal) {
				db, err := boltdb.New(filepath.Join(dir, "evidence.db"))
				require.NoError(t, err)
				j, err := NewJournal(db, 0)
				require.NoError(t, err)
				return db, j
			}
			db, j := open()
			_, err = j.Record(original)
			require.NoError(t, err)
			fullSize, err := j.Used()
			require.NoError(t, err)
			require.NoError(t, db.Close())
			runCompactionCrash(t, dir, "compact", point)
			db, j = open()
			used, err := j.Used()
			require.NoError(t, err)
			if point == "after-commit" {
				require.Less(t, used, fullSize)
				t.Logf("encoded budget charge for the fixture vote: %d bytes full, %d compacted", fullSize, used)
				_, err = j.Get(original.Slot())
				require.ErrorIs(t, err, ErrCertificateUnavailable)
			} else {
				require.Equal(t, fullSize, used)
				got, err := j.Get(original.Slot())
				require.NoError(t, err)
				require.Equal(t, original.S, got.First)
			}
			require.NoError(t, db.Close())
			if point != "after-commit" {
				runCompactionCrash(t, dir, "compact", "after-commit")
			} else {
				assertCompactedVotePairsFromBackup(t, dir, original)
			}
			runCompactionCrash(t, dir, "materialize", point)
			db, j = open()
			defer db.Close()
			backup, err := storage.OpenCutSnapshot(filepath.Join(dir, "backup.db"))
			require.NoError(t, err)
			defer backup.Close()
			j.WithCutReaders(backup) // the primary is unavailable to this reader
			page, err := j.Export(0, 0)
			require.NoError(t, err)
			require.Len(t, page.Records, 1)
			require.Equal(t, original.S, page.Records[0].First)
			used, err = j.Used()
			require.NoError(t, err)
			if point == "after-commit" {
				require.Equal(t, fullSize, used)
			} else {
				require.Less(t, used, fullSize)
			}
			_, err = j.Materialize(t.Context())
			require.NoError(t, err)
			j.WithCutReaders() // both holders can now be retired
			got, err := j.Get(original.Slot())
			require.NoError(t, err)
			require.Equal(t, original.S, got.First)
			next, err := j.NextSeq()
			require.NoError(t, err)
			require.EqualValues(t, 1, next)
		})
	}
}

func assertCompactedVotePairsFromBackup(t *testing.T, dir string, original *Observation) {
	t.Helper()
	sealed, err := os.ReadFile(filepath.Join(dir, "evidence.db"))
	require.NoError(t, err)
	path := filepath.Join(dir, "late-conflict.db")
	require.NoError(t, os.WriteFile(path, sealed, 0o600))
	db, err := boltdb.New(path)
	require.NoError(t, err)
	defer db.Close()
	backup, err := storage.OpenCutSnapshot(filepath.Join(dir, "backup.db"))
	require.NoError(t, err)
	defer backup.Close()
	j, err := NewJournal(db, 0)
	require.NoError(t, err)
	j.WithCutReaders(backup)
	f := newFixture(t)
	conflict := f.Observe(t, original.Author, original.Epoch, original.Round, true, 2)
	res, err := j.Record(conflict)
	require.NoError(t, err)
	require.Equal(t, Paired, res)
	j.WithCutReaders()
	col, err := Collect(j)
	require.NoError(t, err)
	require.Len(t, col.Pairs(), 1)
	require.Equal(t, original.S, col.Pairs()[0].First)
	require.Equal(t, conflict.S, *col.Pairs()[0].Second)
}

func TestCompactionKeepsOriginalWhenIndependentCutOmitsAuthor(t *testing.T) {
	f := newFixture(t)
	dir := t.TempDir()
	root, err := storage.NewBoltStorage(filepath.Join(dir, "root.db"))
	require.NoError(t, err)
	defer root.Close()
	_, err = root.CutCertificateSource()
	require.NoError(t, err)
	path := filepath.Join(dir, "backup.db")
	backupDB, err := storage.NewBoltStorage(path)
	require.NoError(t, err)
	v := f.Vote(t, "1", 2, 12, true, 1)
	cut := evidenceCut(t, 11, certificateFor(v))
	require.NoError(t, root.PutCut(cut))
	cut.Cut.CommitQc = certificateFor(f.Vote(t, "2", 2, 12, true, 1))
	require.NoError(t, backupDB.PutCut(cut))
	control := f.Vote(t, "1", 2, 13, true, 1)
	exact := evidenceCut(t, 12, certificateFor(control))
	require.NoError(t, root.PutCut(exact))
	require.NoError(t, backupDB.PutCut(exact))
	require.NoError(t, backupDB.Close())
	_, err = root.OpenIndependentCutSnapshot(filepath.Join(dir, "root.db"))
	require.ErrorContains(t, err, "separate regular file")
	backup, err := root.OpenIndependentCutSnapshot(path)
	require.NoError(t, err)
	defer backup.Close()
	db, err := boltdb.New(filepath.Join(dir, "evidence.db"))
	require.NoError(t, err)
	defer db.Close()
	j, err := NewJournal(db, 0)
	require.NoError(t, err)
	// An offline reader without backing files distinguishes ordinary rows from links.
	offline, err := NewJournal(db, 0)
	require.NoError(t, err)
	o := NewObserver(j.WithCompaction(root, backup), f.Store, nil, 0).WithCertificates(root)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); o.Run(ctx) }()
	defer func() { cancel(); <-done }()
	o.Offer(v)
	o.Offer(control)
	require.Eventually(t, func() bool {
		_, err := offline.Get(Slot{Author: control.Author, Epoch: 2, Round: 13})
		return errors.Is(err, ErrCertificateUnavailable)
	}, 3*time.Second, time.Millisecond)
	held, err := offline.Get(Slot{Author: v.Author, Epoch: 2, Round: 12})
	require.NoError(t, err)
	require.Equal(t, []byte(v.Signature), held.First.Signature)
}
