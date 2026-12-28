package cmd

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	bolt "go.etcd.io/bbolt"

	"github.com/unicitynetwork/bft-core/core/rootevidence"
	evidencefixture "github.com/unicitynetwork/bft-core/internal/testutils/evidence"
)

func TestEvidenceCheckerRequiresVerdict(t *testing.T) {
	damaged, err := evidenceJournalVerdict("")
	require.Error(t, err)
	require.False(t, damaged)
}

func TestEvidenceCheckerIsolatesDamagedFreelist(t *testing.T) {
	bin := saBuildUbft(t)
	t.Run("unclean", func(t *testing.T) { testDamagedFreelist(t, bin, false) })
	t.Run("clean", func(t *testing.T) { testDamagedFreelist(t, bin, true) })
}

func testDamagedFreelist(t *testing.T, bin string, clean bool) {
	path := filepath.Join(t.TempDir(), "evidence.db")
	if clean {
		j, err := rootevidence.OpenRollingJournal(path, 0, nil)
		require.NoError(t, err)
		require.NoError(t, j.Close())
	}
	db, err := bolt.Open(path, 0600, nil)
	require.NoError(t, err)
	if !clean {
		require.NoError(t, db.Update(func(tx *bolt.Tx) error {
			_, err := tx.CreateBucket([]byte("default"))
			return err
		}))
	}
	var freelist int
	require.NoError(t, db.View(func(tx *bolt.Tx) error {
		for id := 2; ; id++ {
			info, err := tx.Page(id)
			if err != nil || info == nil {
				return err
			}
			if info.Type == "freelist" {
				freelist = id
				return nil
			}
		}
	}))
	require.Positive(t, freelist)
	offset := int64(freelist*db.Info().PageSize + 8)
	require.NoError(t, db.Close())
	damaged, err := checkEvidenceJournalWith(t.Context(), bin, path)
	require.NoError(t, err)
	require.False(t, damaged)
	file, err := os.OpenFile(path, os.O_WRONLY, 0600)
	require.NoError(t, err)
	_, err = file.WriteAt([]byte{0, 0}, offset)
	require.NoError(t, err)
	require.NoError(t, file.Close())

	original, err := os.ReadFile(path)
	require.NoError(t, err)
	damaged, err = checkEvidenceJournalWith(t.Context(), bin, path)
	require.True(t, damaged, "the checker must reject the active freelist before the worker opens it")
	require.Error(t, err)

	f := evidencefixture.New(t)
	require.NoError(t, f.Store.ActivateSigning(2, f.Config))
	var log bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&log, nil))
	o := rootevidence.NewRollingObserver(path, 0, f.Store, logger, func(ctx context.Context, path string) (bool, error) {
		return checkEvidenceJournalWith(ctx, bin, path)
	}).WithRound(func() uint64 { return 12 })
	t.Run("record", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() { defer close(done); o.Run(ctx) }()
		defer func() { cancel(); <-done }()
		o.Offer(f.Vote(t, "1", 2, 12, true, 1))
		o.Offer(f.Vote(t, "1", 2, 12, true, 2))
		require.Eventually(t, func() bool {
			return o.Stats().Conflicts == 1 || o.Coverage().Disabled
		}, 5*time.Second, time.Millisecond)
	})
	require.False(t, o.Coverage().Disabled, log.String())
	saved, err := filepath.Glob(path + ".corrupt-*")
	require.NoError(t, err)
	require.Len(t, saved, 1)
	require.Contains(t, log.String(), "damaged evidence journal set aside")
	require.Contains(t, log.String(), saved[0])
	preserved, err := os.ReadFile(saved[0])
	require.NoError(t, err)
	require.Equal(t, original, preserved)
	j, err := rootevidence.OpenRollingJournal(path, 0, nil)
	require.NoError(t, err)
	require.EqualValues(t, 1, j.Conflicts())
	require.NoError(t, j.Close())
}
