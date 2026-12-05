package handoffview

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/epoch/format"
)

func TestReadinessGraceUsesTheFirstSufficientSetForEachContext(t *testing.T) {
	start := time.Now()
	ctx := q3format.ReceiptContext{Attempt: 1, BodyID: [32]byte{1}}
	quorum := q3format.ReadinessResult{Root: q3format.ReadinessWeight{Signed: 3, Total: 4, Threshold: 3}}
	insufficient := quorum
	insufficient.Root.Signed = 2
	full := quorum
	full.Root.Signed = 4

	var g ReadinessGrace
	require.False(t, g.MayPropose(ctx, start.Add(-time.Hour), TestnetReadinessGrace, insufficient))
	require.False(t, g.MayPropose(ctx, start, TestnetReadinessGrace, quorum))
	require.False(t, g.MayPropose(ctx, start.Add(TestnetReadinessGrace-time.Nanosecond), TestnetReadinessGrace, quorum))
	require.True(t, g.MayPropose(ctx, start.Add(TestnetReadinessGrace), TestnetReadinessGrace, quorum))

	other := ctx
	other.BodyID[0]++
	require.False(t, g.MayPropose(other, start.Add(time.Minute), TestnetReadinessGrace, quorum))
	require.True(t, g.MayPropose(other, start.Add(time.Minute), TestnetReadinessGrace, full))

	var restarted ReadinessGrace
	require.False(t, restarted.MayPropose(ctx, start.Add(time.Hour), LongEpochReadinessGrace, quorum))
	require.False(t, restarted.MayPropose(ctx, start.Add(time.Hour+TestnetReadinessGrace), LongEpochReadinessGrace, quorum))
	require.True(t, restarted.MayPropose(ctx, start.Add(time.Hour+LongEpochReadinessGrace), LongEpochReadinessGrace, quorum))
}

func TestReadinessGraceUsesTheGenesisElectionCadence(t *testing.T) {
	require.Equal(t, TestnetReadinessGrace, ReadinessGraceForCadence(300))
	require.Equal(t, TestnetReadinessGrace, ReadinessGraceForCadence(24*60*60-1))
	require.Equal(t, LongEpochReadinessGrace, ReadinessGraceForCadence(24*60*60))
}
