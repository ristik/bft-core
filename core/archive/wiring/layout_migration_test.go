package archivewiring

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/crypto"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/archive"
	"github.com/unicitynetwork/bft-core/core/archive/archivetest"
	"github.com/unicitynetwork/bft-core/internal/testutils/logger"
)

// The node's background migration moves an archive an earlier binary wrote to the packed layout, a step at a time, the records readable
// throughout; it picks up a directory-layout record placed later (a joiner's seed), and stops with its context.
func TestLayoutMigrationMovesAnEarlierArchiveAndPicksUpLaterSeeds(t *testing.T) {
	dir, err := os.MkdirTemp("", "archive-layout-migration-")
	require.NoError(t, err)
	var joinWorker func() bool
	t.Cleanup(func() {
		if joinWorker == nil || joinWorker() {
			require.NoError(t, os.RemoveAll(dir))
		}
	})
	base, rec := transportFixture()
	record := func(i int) (archive.Request, *archive.Record) {
		r := *rec
		r.Header = append(bytes.Clone(rec.Header), byte(i), byte(i>>8))
		q := base
		copy(q.BlockHash[:], crypto.Keccak256(r.Header))
		return q, &r
	}
	const n = 2*archive.MaxPutBatch + 3
	var legacy []string
	for i := 0; i < n; i++ {
		q, r := record(i)
		name, err := archivetest.WriteDirectoryLayout(dir, q, r, false)
		require.NoError(t, err)
		legacy = append(legacy, name)
	}
	store, err := archive.Open(dir)
	require.NoError(t, err)
	// Wait for the worker to finish each pass. The real fsyncs can take more than
	// ten seconds on a busy macOS disk, even while the migration is making progress.
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	done := make(chan struct{})
	// Share the shutdown result with cleanup. A worker that misses its
	// deadline may still be using the scratch directory.
	joinWorker = sync.OnceValue(func() bool {
		cancel()
		const shutdownTimeout = 5 * time.Second
		timer := time.NewTimer(shutdownTimeout)
		defer timer.Stop()
		select {
		case <-done:
			return true
		case <-timer.C:
			t.Errorf("migration worker did not stop within %s; leaving scratch directory %s", shutdownTimeout, dir)
			return false
		}
	})
	const completed = "archive layout migration complete"
	events := make(chan slog.Record)
	log := slog.New(logger.NewLoggerHook(slog.NewTextHandler(io.Discard, nil), func(ctx context.Context, event slog.Record) {
		if event.Message == completed || event.Level >= slog.LevelWarn {
			select {
			case events <- event:
			case <-ctx.Done():
			}
		}
	}))
	var runErr error
	go func() {
		defer close(done)
		runErr = (&LayoutMigration{Archive: store, Log: log, Pause: time.Millisecond, Recheck: 20 * time.Millisecond}).Run(ctx)
	}()
	waitForMigration := func() {
		t.Helper()
		select {
		case event := <-events:
			var line bytes.Buffer
			_ = slog.NewTextHandler(&line, nil).Handle(ctx, event)
			require.Equal(t, completed, event.Message, "%s", line.String())
			t.Log(line.String())
		case <-done:
			t.Fatalf("migration exited before completing: %v", runErr)
		case <-ctx.Done():
			t.Fatalf("waiting for migration completion: %v", ctx.Err())
		}
	}
	for i := 0; i < n; i++ {
		q, r := record(i)
		got, err := store.Get(q)
		require.NoError(t, err, "record %d during the migration", i)
		require.Equal(t, r.Header, got.Header)
	}
	waitForMigration()
	for _, name := range legacy {
		_, err := os.Stat(filepath.Join(dir, name))
		require.ErrorIs(t, err, os.ErrNotExist)
	}
	q, r := record(n)
	name, err := archivetest.WriteDirectoryLayout(dir, q, r, false)
	require.NoError(t, err)
	waitForMigration()
	_, err = os.Stat(filepath.Join(dir, name))
	require.ErrorIs(t, err, os.ErrNotExist, "a later seed is migrated on the recheck")
	for i := 0; i <= n; i++ {
		q, _ := record(i)
		_, err := store.Get(q)
		require.NoError(t, err, "record %d after the migration", i)
	}
	if joinWorker() {
		require.ErrorIs(t, runErr, context.Canceled)
	}
}
