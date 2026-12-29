package quality

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestContinueKeepsWindowsAndHealth(t *testing.T) {
	a := weighted(t, [][2]uint64{{1, 1}, {2, 1}, {3, 1}, {4, 1}, {5, 1}})
	s, err := NewState(TestProfile, 1, a)
	require.NoError(t, err)
	r := newTurnTrace(t, s)
	for i := range uint64(30) {
		r.root(1+i%5, allBut(a, 3))
		if r.owner() == 3 {
			r.resolve(Timeout)
		} else {
			r.resolve(Block)
		}
	}
	s = r.state
	before := s.Encode()
	next, err := s.Continue(2, a)
	require.NoError(t, err)
	want := s.Summary(1, 0)
	want.RootEpoch, want.ShardEpoch = 2, 2
	require.Equal(t, want, next.Summary(2, 0))
	require.Equal(t, s.health, next.health)
	require.Zero(t, next.passedOver)
	decoded, err := DecodeState(next.Encode(), TestProfile, 2, a)
	require.NoError(t, err)
	require.Equal(t, next.Encode(), decoded.Encode())
	next.turns[0].evm[0].slot++
	next.samples[0].voters[0] ^= 1
	require.Equal(t, before, s.Encode(), "the closing state is untouched")

	_, err = s.Continue(1, a)
	require.ErrorIs(t, err, ErrBounds)
	_, err = s.Continue(2, weighted(t, [][2]uint64{{1, 1}, {2, 1}, {3, 1}, {4, 1}, {5, 2}}))
	require.ErrorIs(t, err, ErrMismatch)

	// The record of the new epoch: counters from zero, the closing summary with its observation round, and the closing record before it.
	raw, err := EncodePair(Record{Summary: s.Summary(1, 40)}, Record{Counters: [7]uint64{7}, Summary: s.Summary(1, 40)})
	require.NoError(t, err)
	closing, err := DecodePair(raw)
	require.NoError(t, err)
	pair, err := closing.CarrySummary(2, 2, a)
	require.NoError(t, err)
	require.Equal(t, closing.CurrentBytes(), pair.PreviousBytes())
	first := s.Summary(2, 40)
	first.RootEpoch = 2
	require.Equal(t, Record{Summary: first}, pair.Current())
	_, err = closing.CarrySummary(2, 1, a)
	require.ErrorIs(t, err, ErrBounds, "a parameter result starts a new shard epoch")
	_, err = closing.CarrySummary(1, 2, a)
	require.ErrorIs(t, err, ErrBounds)
}
