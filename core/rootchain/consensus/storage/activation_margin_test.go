package storage

import (
	"bytes"
	"math"
	"testing"

	"github.com/stretchr/testify/require"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
)

// The margin between a record and the activation round it must still commit before is one named number, used by the Prepare floor and by
// the leader's Commit adjustment. It used to be the literal 8 in both places (audit note on handoff_operator.go), so editing one would have
// silently broken the assumption that a Freeze ordered at the end of the lapse window still commits before the activation the Prepare chose.
func TestTheActivationMarginIsOneNumberForThePrepareFloorAndTheCommitAdjustment(t *testing.T) {
	require.EqualValues(t, PrepareFreezeLapseRounds+HandoffActivationMarginRounds, PrepareActivationFloorRounds)

	t.Run("a nearer activation is moved out to the margin", func(t *testing.T) {
		got, ok := CommitActivationRound(5, 100)
		require.True(t, ok)
		require.EqualValues(t, 100+HandoffActivationMarginRounds, got)
		got, ok = CommitActivationRound(100+HandoffActivationMarginRounds-1, 100)
		require.True(t, ok)
		require.EqualValues(t, 100+HandoffActivationMarginRounds, got, "one round short of the margin is still moved")
	})
	t.Run("an activation that already leaves the margin is kept", func(t *testing.T) {
		got, ok := CommitActivationRound(100+HandoffActivationMarginRounds, 100)
		require.True(t, ok)
		require.EqualValues(t, 100+HandoffActivationMarginRounds, got)
		got, ok = CommitActivationRound(1000, 100)
		require.True(t, ok)
		require.EqualValues(t, 1000, got)
	})
	t.Run("the Prepare floor and the Commit adjustment agree at the end of the lapse window", func(t *testing.T) {
		const prepared = 1000
		activation := uint64(prepared + PrepareActivationFloorRounds) // the nearest activation a Prepare may ask for
		lastFreeze := uint64(prepared + PrepareFreezeLapseRounds)     // a Freeze ordered as late as the window allows
		got, ok := CommitActivationRound(activation, lastFreeze)
		require.True(t, ok)
		require.Equal(t, activation, got, "the floor already leaves the margin after the last Freeze, so the Commit does not move it")
		got, ok = CommitActivationRound(activation, lastFreeze+1)
		require.True(t, ok)
		require.Equal(t, activation+1, got, "one round later it would, by exactly the margin")
	})
	t.Run("the margin cannot overflow the round", func(t *testing.T) {
		_, ok := CommitActivationRound(0, math.MaxUint64)
		require.False(t, ok)
		_, ok = CommitActivationRound(0, math.MaxUint64-HandoffActivationMarginRounds+1)
		require.False(t, ok)
		got, ok := CommitActivationRound(0, math.MaxUint64-HandoffActivationMarginRounds)
		require.True(t, ok)
		require.EqualValues(t, uint64(math.MaxUint64), got)
	})
}

// The Commit's activation round is a function of the endorsed state and the Commit's own round: one value is admitted at each round, whoever
// leads it, and it is at most PrepareActivationFloorRounds after the Prepare or HandoffActivationMarginRounds after the Commit.
func TestCommitActivationRoundIsFixedByBlockValidation(t *testing.T) {
	exactActivationRounds(t)
	zero, body, frozen, tr, parent := make([]byte, 32), bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32), bytes.Repeat([]byte{3}, 32), bytes.Repeat([]byte{4}, 32)
	auth := movingParentAuthority{parent: &parent}
	const prepared, freeze = uint64(100), uint64(101)
	const activation = prepared + PrepareActivationFloorRounds
	rec := func(kind string, round, activation uint64) []byte {
		r := handoffstate.OrderedHandoffRecord{Network: 5, Epoch: 1, Kind: kind, OrderedRound: round, ActivationRound: activation, PredecessorBodyID: zero,
			NextBodyID: body, FrozenID: frozen, SuccessorTRHash: zero}
		switch kind {
		case "prepare":
			r.FrozenID = zero
		case "commit":
			r.SuccessorTRHash = tr
		}
		return r.Bytes()
	}
	p, err := applyHandoffRecord(initialControl(5), rec("prepare", prepared, activation), 5, 1, prepared, auth, nil)
	require.NoError(t, err)
	p.FrozenParent = parent
	_, err = applyHandoffRecord(p, rec("freeze", freeze, activation+1), 5, 1, freeze, auth, []byte{0xa0})
	require.ErrorIs(t, err, ErrHandoffRecord, "a Freeze repeats the Prepare's activation round")
	endorsed, err := applyHandoffRecord(p, rec("freeze", freeze, activation), 5, 1, freeze, auth, []byte{0xa0})
	require.NoError(t, err)
	for _, round := range []uint64{freeze + 1, activation - HandoffActivationMarginRounds, activation - HandoffActivationMarginRounds + 1, activation, activation + 1000} {
		want := max(activation, round+HandoffActivationMarginRounds)
		committed, err := applyHandoffRecord(endorsed, rec("commit", round, want), 5, 1, round, auth, nil)
		require.NoError(t, err, "round %d", round)
		require.Equal(t, "committed", committed.Phase)
		for _, other := range []uint64{0, round, want - 1, want + 1, 1 << 62, math.MaxUint64} {
			_, err := applyHandoffRecord(endorsed, rec("commit", round, other), 5, 1, round, auth, nil)
			require.ErrorIs(t, err, ErrHandoffRecord, "round %d, activation %d", round, other)
		}
	}
	_, err = applyHandoffRecord(endorsed, rec("commit", math.MaxUint64-3, math.MaxUint64), 5, 1, math.MaxUint64-3, auth, nil)
	require.ErrorIs(t, err, ErrHandoffRecord, "the margin overflows")
}
