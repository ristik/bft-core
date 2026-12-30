package archivewiring

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/archive"
	"github.com/unicitynetwork/bft-core/core/archive/frontier"
	"github.com/unicitynetwork/bft-core/evm/admission/progress"
)

type waitLog struct {
	bytes.Buffer
}

// take returns "level msg block" for every line logged since the last call.
func (l *waitLog) take(t *testing.T) []string {
	t.Helper()
	var out []string
	for dec := json.NewDecoder(&l.Buffer); dec.More(); {
		var line struct {
			Level, Msg string
			Block      uint64
		}
		require.NoError(t, dec.Decode(&line))
		out = append(out, fmt.Sprintf("%s %s %d", line.Level, line.Msg, line.Block))
	}
	return out
}

func TestFrontierWaitingLogLevels(t *testing.T) {
	t.Parallel()
	log := &waitLog{}
	now := time.Unix(1000, 0)
	w := &FrontierWorker{Log: slog.New(slog.NewJSONHandler(log, &slog.HandlerOptions{Level: slog.LevelDebug})), now: func() time.Time { return now }}
	after := func(d time.Duration, err error) []string {
		now = now.Add(d)
		w.logWaiting(context.Background(), err)
		return log.take(t)
	}
	waiting := fmt.Errorf("frontier advance: %w", frontier.ErrAcknowledgment)

	// a block that gets through quickly is only ever a debug line
	w.nextHeight.Store(10)
	require.Equal(t, []string{"DEBUG certified frontier waiting 10"}, after(0, waiting))
	w.nextHeight.Store(11)
	require.Empty(t, after(2*time.Second, nil))

	// a lasting wait: debug up to 30 s, then one warning a minute, also across different waiting errors
	require.Equal(t, []string{"DEBUG certified frontier waiting 11"}, after(0, waiting))
	require.Equal(t, []string{"DEBUG certified frontier waiting 11"}, after(30*time.Second, archive.ErrUnavailable))
	require.Equal(t, []string{"WARN certified frontier waiting 11"}, after(time.Second, frontier.ErrUnavailable))
	require.Equal(t, []string{"DEBUG certified frontier waiting 11"}, after(59*time.Second, configuredprogress.ErrStale))
	require.Equal(t, []string{"WARN certified frontier waiting 11"}, after(time.Second, waiting))
	require.Empty(t, after(2*time.Second, nil), "a pass without an error that did not cover the block ends nothing")

	// another error keeps its level and does not restart the wait
	require.Equal(t, []string{"WARN certified frontier waiting 0"}, after(0, errors.New("broken")))

	// through: one info line; the next block starts its own wait
	w.nextHeight.Store(12)
	require.Equal(t, []string{"INFO certified frontier advanced after waiting 11", "DEBUG certified frontier waiting 12"}, after(2*time.Second, waiting))
}

// A pass records which block the frontier is waiting for.
func TestFrontierPassRecordsTheWaitingBlock(t *testing.T) {
	t.Parallel()
	_, w := advanceFixture(t, 6)
	require.NoError(t, w.Pass(context.Background()))
	require.EqualValues(t, passCoverage+1, w.nextHeight.Load())
	require.NoError(t, w.Pass(context.Background()))
	require.EqualValues(t, 7, w.nextHeight.Load())
}
