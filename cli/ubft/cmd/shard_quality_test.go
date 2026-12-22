package cmd

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/continuity/quality"
)

func TestQualityIssuanceRequiresExactRotationAndReset(t *testing.T) {
	summary := quality.Summary{Profile: quality.TestProfile, RootEpoch: 1, ShardEpoch: 1, Rows: make([]quality.Row, 4)}
	for i := range summary.Rows {
		summary.Rows[i] = quality.Row{Lower: quality.Fraction{Den: 1}, Upper: quality.Fraction{Num: 1, Den: 1}}
	}
	initial := quality.Record{Summary: summary}
	last := initial
	last.Summary.ObservationRound = 7
	last.Counters[0] = 9
	pair := func(previous, current quality.Record) *quality.Pair {
		t.Helper()
		raw, err := quality.EncodePair(previous, current)
		require.NoError(t, err)
		p, err := quality.DecodePair(raw)
		require.NoError(t, err)
		return p
	}
	genesis := pair(initial, initial)
	g := qualityIssuance{previous: genesis.PreviousBytes(), reset: genesis.CurrentBytes()}
	require.NoError(t, g.check(genesis, bytes.Repeat([]byte{1}, 32), true))
	require.ErrorIs(t, g.check(genesis, bytes.Repeat([]byte{1}, 32), false), quality.ErrMismatch)

	closing := pair(initial, last)
	for _, shard := range []uint64{1, 2} {
		t.Run(map[uint64]string{1: "root-only", 2: "shard-rotation"}[shard], func(t *testing.T) {
			next := summary
			next.RootEpoch, next.ShardEpoch = 2, shard
			reset, err := closing.ResetSummary(next)
			require.NoError(t, err)
			tr := bytes.Repeat([]byte{2}, 32)
			anchor := qualityIssuance{previous: reset.PreviousBytes(), reset: reset.CurrentBytes(), resetTR: tr}
			require.NoError(t, anchor.check(reset, tr, false))
			require.ErrorIs(t, anchor.check(reset, bytes.Repeat([]byte{3}, 32), false), quality.ErrMismatch)
			wrong := reset.Previous()
			wrong.Counters[0]++
			require.ErrorIs(t, anchor.check(pair(wrong, reset.Current()), tr, false), quality.ErrMismatch)
			altered := reset.Current()
			altered.Counters[0]++
			require.ErrorIs(t, anchor.check(pair(reset.Previous(), altered), tr, false), quality.ErrMismatch)
			ordinary := reset.Current()
			ordinary.Summary.ObservationRound = 14
			ordinary.Counters[0]++
			require.NoError(t, anchor.check(pair(reset.Previous(), ordinary), bytes.Repeat([]byte{3}, 32), false))
			require.ErrorIs(t, anchor.check(pair(reset.Previous(), ordinary), tr, false), quality.ErrMismatch)
		})
	}
}
