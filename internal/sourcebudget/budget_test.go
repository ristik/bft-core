package sourcebudget

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestAttemptLeavesAUsefulInterval(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2500*time.Millisecond)
	defer cancel()
	first, stop := Attempt(ctx, 16, 800*time.Millisecond)
	defer stop()
	deadline, ok := first.Deadline()
	require.True(t, ok)
	require.Greater(t, time.Until(deadline), 500*time.Millisecond)
	require.LessOrEqual(t, time.Until(deadline), 800*time.Millisecond)

	short, end := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer end()
	last, stopLast := Attempt(short, 15, 800*time.Millisecond)
	defer stopLast()
	want, _ := short.Deadline()
	got, _ := last.Deadline()
	require.Equal(t, want, got)
}

func TestOrderPrefersFreshThenOldestFailure(t *testing.T) {
	now := time.Now()
	h := History[string]{failed: map[string]time.Time{
		"a": now.Add(-15 * time.Second),
		"b": now.Add(-45 * time.Second),
		"c": now.Add(-61 * time.Second),
	}}
	sources := []string{"a", "b", "c", "d"}
	id := func(s string) string { return s }
	require.Equal(t, []string{"c", "d", "b", "a"}, Order(&h, sources, id))
	require.Equal(t, []string{"b", "a"}, Order(&h, sources[:2], id))
	h.Record("a", nil)
	require.Equal(t, []string{"a", "c", "d", "b"}, Order(&h, sources, id))
}
