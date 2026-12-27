package cmd

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	bolt "go.etcd.io/bbolt"

	"github.com/unicitynetwork/bft-core/core/rootevidence"
	evidencefixture "github.com/unicitynetwork/bft-core/internal/testutils/evidence"
)

func TestEvidenceCheckerIsolatesDamagedFreelist(t *testing.T) {
	bin := saBuildUbft(t)
	path := filepath.Join(t.TempDir(), "evidence.db")
	db, err := bolt.Open(path, 0600, nil)
	require.NoError(t, err)
	require.NoError(t, db.Update(func(tx *bolt.Tx) error {
		_, err := tx.CreateBucket([]byte("default"))
		return err
	}))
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

	// The checker's goroutine may panic. The parent still has to start
	// recording in the replacement journal and leave the original intact.
	f := evidencefixture.New(t)
	require.NoError(t, f.Store.ActivateSigning(2, f.Config))
	o := rootevidence.NewRollingObserver(path, 0, f.Store, nil, func(ctx context.Context, path string) (bool, error) {
		return checkEvidenceJournalWith(ctx, bin, path)
	}).WithRound(func() uint64 { return 12 })
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); o.Run(ctx) }()
	defer func() { cancel(); <-done }()
	o.Offer(f.Vote(t, "1", 2, 12, true, 1))
	o.Offer(f.Vote(t, "1", 2, 12, true, 2))
	require.Eventually(t, func() bool { return o.Stats().Conflicts == 1 }, 5*time.Second, time.Millisecond)
	saved, err := filepath.Glob(path + ".corrupt-*")
	require.NoError(t, err)
	require.Len(t, saved, 1)
	require.False(t, o.Coverage().Disabled)
}
