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

// take returns "level msg block behind" for every line logged since the last call.
func (l *waitLog) take(t *testing.T) []string {
	t.Helper()
	var out []string
	for dec := json.NewDecoder(&l.Buffer); dec.More(); {
		var line struct {
			Level, Msg    string
			Block, Behind uint64
		}
		require.NoError(t, dec.Decode(&line))
		out = append(out, fmt.Sprintf("%s %s %d %d", line.Level, line.Msg, line.Block, line.Behind))
	}
	return out
}

type waitClock struct {
	w   *FrontierWorker
	log *waitLog
	now time.Time
}

func newWaitClock(w *FrontierWorker) *waitClock {
	c := &waitClock{w: w, log: &waitLog{}, now: time.Unix(1000, 0)}
	w.Log = slog.New(slog.NewJSONHandler(c.log, &slog.HandlerOptions{Level: slog.LevelDebug}))
	w.now = func() time.Time { return c.now }
	return c
}

// after logs the outcome of a pass d after the previous one.
func (c *waitClock) after(t *testing.T, d time.Duration, err error) []string {
	t.Helper()
	c.now = c.now.Add(d)
	c.w.logWaiting(context.Background(), err)
	return c.log.take(t)
}

// frontierAt sets what an advance records: the frontier anchor and the newest certified block.
func (c *waitClock) frontierAt(anchor, newest uint64) {
	c.w.nextHeight.Store(anchor + 1)
	c.w.newestHeight.Store(newest)
}

func TestFrontierWaitingLogLevels(t *testing.T) {
	t.Parallel()
	c := newWaitClock(&FrontierWorker{})
	waiting := fmt.Errorf("frontier advance: %w", frontier.ErrAcknowledgment)

	// a block that gets through quickly is only ever a debug line
	c.frontierAt(9, 9)
	require.Empty(t, c.after(t, 0, nil))
	c.frontierAt(9, 10)
	require.Equal(t, []string{"DEBUG certified frontier waiting 10 1"}, c.after(t, 2*time.Second, waiting))
	c.frontierAt(10, 10)
	require.Empty(t, c.after(t, 2*time.Second, nil))

	// a lasting wait: debug up to 30 s, then one warning a minute, also across different waiting errors
	c.frontierAt(10, 11)
	require.Equal(t, []string{"DEBUG certified frontier waiting 11 1"}, c.after(t, 30*time.Second, archive.ErrUnavailable))
	require.Equal(t, []string{"WARN certified frontier waiting 11 1"}, c.after(t, time.Second, frontier.ErrUnavailable))
	require.Equal(t, []string{"DEBUG certified frontier waiting 11 1"}, c.after(t, 59*time.Second, configuredprogress.ErrStale))
	require.Equal(t, []string{"WARN certified frontier waiting 11 1"}, c.after(t, time.Second, waiting))

	// another error keeps its level
	require.Equal(t, []string{"WARN certified frontier waiting 0 0"}, c.after(t, 0, errors.New("broken")))

	// caught up: one info line
	c.frontierAt(11, 11)
	require.Equal(t, []string{"INFO certified frontier caught up after waiting 0 0"}, c.after(t, 2*time.Second, nil))
	require.Empty(t, c.after(t, 2*time.Second, nil))
}

// A worker that covers one block for each new one is never caught up, whether its passes fail or not.
func TestFrontierWaitingLogMovingBacklog(t *testing.T) {
	t.Parallel()
	for name, err := range map[string]error{"nil pass": nil, "waiting error": frontier.ErrAcknowledgment} {
		c := newWaitClock(&FrontierWorker{})
		c.frontierAt(100, 100)
		require.Empty(t, c.after(t, 0, nil))
		for i := uint64(1); i <= 3; i++ {
			c.frontierAt(100+i, 103+i)
			require.Equal(t, []string{fmt.Sprintf("DEBUG certified frontier waiting %d 3", 101+i)}, c.after(t, 9*time.Second, err), name)
		}
		c.frontierAt(104, 107)
		require.Equal(t, []string{"WARN certified frontier waiting 105 3"}, c.after(t, 9*time.Second, err), name)
		c.frontierAt(105, 108)
		require.Equal(t, []string{"DEBUG certified frontier waiting 106 3"}, c.after(t, 9*time.Second, err), name)
		c.frontierAt(108, 108)
		require.Equal(t, []string{"INFO certified frontier caught up after waiting 0 0"}, c.after(t, 2*time.Second, nil), name)
	}
}

// With no new certified block there is nothing to cover, however long that lasts.
func TestFrontierWaitingLogIdle(t *testing.T) {
	t.Parallel()
	c := newWaitClock(&FrontierWorker{})
	c.frontierAt(100, 100)
	for range 5 {
		require.Empty(t, c.after(t, 10*time.Minute, nil))
	}
	c.frontierAt(100, 101)
	require.Equal(t, []string{"DEBUG certified frontier waiting 101 1"}, c.after(t, 2*time.Second, nil))
}

// A real pass that returns nil with certified blocks left is behind until a later one covers them.
func TestFrontierPassRecordsWhatIsLeftToCover(t *testing.T) {
	t.Parallel()
	_, w := advanceFixture(t, 6)
	c := newWaitClock(w)
	pass := func(d time.Duration) []string {
		err := w.Pass(context.Background())
		require.NoError(t, err)
		c.log.Reset() // the pass's own debug lines
		return c.after(t, d, err)
	}
	require.Equal(t, []string{"DEBUG certified frontier waiting 5 2"}, pass(0))
	require.Empty(t, pass(2*time.Second))
}
