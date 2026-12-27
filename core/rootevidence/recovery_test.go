package rootevidence_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	bolt "go.etcd.io/bbolt"

	. "github.com/unicitynetwork/bft-core/core/rootevidence"
)

func TestRollingWorkerChecksUncleanJournalBeforeUse(t *testing.T) {
	f := newFixture(t)
	path := filepath.Join(t.TempDir(), "evidence.db")
	j, err := OpenRollingJournal(path, 0, nil)
	require.NoError(t, err)
	for _, exec := range []byte{1, 2} {
		_, err = j.Record(f.Observe(t, "1", 2, 12, true, exec))
		require.NoError(t, err)
	}
	require.NoError(t, j.Close())
	// Simulate a process that invalidated its clean mark and died.
	db, err := bolt.Open(path, 0600, nil)
	require.NoError(t, err)
	require.NoError(t, db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket([]byte("default")).Delete([]byte("m/clean"))
	}))
	require.NoError(t, db.Close())
	entered, release := make(chan struct{}), make(chan struct{})
	o := NewRollingObserver(path, 0, f.Store, nil, func(ctx context.Context, path string) (bool, error) {
		close(entered)
		select {
		case <-ctx.Done():
			return false, ctx.Err()
		case <-release:
			return CheckJournalFile(path)
		}
	}).WithRound(func() uint64 { return 13 })
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); o.Run(ctx) }()
	defer func() { cancel(); <-done }()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("worker never checked the journal")
	}
	o.Offer(f.Vote(t, "2", 2, 13, true, 1))
	require.Zero(t, o.Stats().Kept)
	close(release)
	require.Eventually(t, func() bool { return o.Stats().Kept == 1 }, 4*time.Second, time.Millisecond)
	require.EqualValues(t, 1, o.Stats().Conflicts)
	require.False(t, o.Coverage().Disabled)
}

func TestRollingWorkerSetsAsideDamagedMeta(t *testing.T) {
	f := newFixture(t)
	path := filepath.Join(t.TempDir(), "evidence.db")
	j, err := OpenRollingJournal(path, 0, nil)
	require.NoError(t, err)
	require.NoError(t, j.Close())
	file, err := os.OpenFile(path, os.O_WRONLY, 0600)
	require.NoError(t, err)
	_, err = file.WriteAt(make([]byte, 2*os.Getpagesize()), 0)
	require.NoError(t, err)
	require.NoError(t, file.Close())
	o := NewRollingObserver(path, 0, f.Store, nil, func(_ context.Context, path string) (bool, error) {
		return CheckJournalFile(path)
	}).WithRound(func() uint64 { return 12 })
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); o.Run(ctx) }()
	defer func() { cancel(); <-done }()
	o.Offer(f.Vote(t, "1", 2, 12, true, 1))
	o.Offer(f.Vote(t, "1", 2, 12, true, 2))
	require.Eventually(t, func() bool { return o.Stats().Conflicts == 1 }, 3*time.Second, time.Millisecond)
	saved, err := filepath.Glob(path + ".corrupt-*")
	require.NoError(t, err)
	require.Len(t, saved, 1)
	require.False(t, o.Coverage().Disabled)
}

func TestRollingWorkerSurvivesDamagedLeafOnFirstUse(t *testing.T) {
	f := newFixture(t)
	path := filepath.Join(t.TempDir(), "evidence.db")
	j, err := OpenRollingJournal(path, 0, nil)
	require.NoError(t, err)
	for n := uint64(12); n < 44; n++ {
		_, err = j.Record(f.Observe(t, "1", 2, n, true, 1))
		require.NoError(t, err)
	}
	require.NoError(t, j.Close())
	// Damage a live slot leaf, away from metadata and the freelist. A valid
	// meta page and clean marker alone cannot protect subsequent reads.
	db, err := bolt.Open(path, 0600, nil)
	require.NoError(t, err)
	pageSize := db.Info().PageSize
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	var leaf int
	require.NoError(t, db.View(func(tx *bolt.Tx) error {
		for id := 2; ; id++ {
			info, err := tx.Page(id)
			if err != nil || info == nil {
				return err
			}
			if info.Type == "leaf" && bytes.Contains(raw[id*pageSize:(id+1)*pageSize], []byte("s/")) &&
				!bytes.Contains(raw[id*pageSize:(id+1)*pageSize], []byte("m/clean")) {
				leaf = id
			}
		}
	}))
	require.NoError(t, db.Close())
	require.Positive(t, leaf)
	file, err := os.OpenFile(path, os.O_WRONLY, 0600)
	require.NoError(t, err)
	// The page flags follow the eight-byte page ID.
	_, err = file.WriteAt([]byte{0, 0}, int64(leaf*pageSize+8))
	require.NoError(t, err)
	require.NoError(t, file.Close())
	j, err = OpenRollingJournal(path, 0, nil)
	require.NoError(t, err, "metadata and the freelist still open")
	o := NewObserver(j, f.Store, nil, 0).WithRound(func() uint64 { return 43 })
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan struct{})
	go func() { defer close(done); o.Run(ctx) }()
	o.Offer(f.Vote(t, "1", 2, 43, true, 1))
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("worker did not isolate the damaged page")
	}
	require.True(t, o.Coverage().Disabled)
	require.EqualValues(t, 1, o.Coverage().StoreFailures)
	require.EqualValues(t, 1, o.Stats().Failed)
	require.False(t, o.Healthy())
	require.NoError(t, j.Close())
}
