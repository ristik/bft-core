package storage

import (
	"bytes"
	"github.com/unicitynetwork/bft-core/core/epoch/rules/backoff"
	"math"
	"testing"

	"github.com/stretchr/testify/require"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
)

// Record-only fixtures use the default Prepare window; block execution resolves it from the parent.
func applyHandoffRecord(previous *handoffstate.ControlState, data []byte, network, epoch, round uint64, authority handoffAuthority, companion []byte) (*handoffstate.ControlState, error) {
	return applyHandoffRecordWithWindow(previous, data, network, epoch, backoff.Moment{Round: round}, authority, companion, func() (uint64, error) {
		return PrepareFreezeLapseRounds, nil
	})
}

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

// derivedTestRules is the V3 rule set of a chain of protocol revision 4 for the record tests: Derived is all they read of it.
type derivedTestRules struct{}

func (derivedTestRules) Derived() bool                     { return true }
func (derivedTestRules) VerifyBody([]byte) (V3Body, error) { return V3Body{}, ErrHandoffRecord }
func (derivedTestRules) Prior(uint64, uint64, uint64, []byte) ([]byte, error) {
	return nil, ErrHandoffRecord
}
func (derivedTestRules) VerifyCandidate([]byte, []byte, uint64, []byte) error {
	return ErrHandoffRecord
}
func (derivedTestRules) VerifyReceipts([]byte, []byte, []byte, uint64, []byte) error {
	return ErrHandoffRecord
}

// derivedAuthority is a test authority on a chain of protocol revision 4.
type derivedAuthority struct{ handoffAuthority }

func (derivedAuthority) v3Rules() V3FreezeRules { return derivedTestRules{} }

// The exact activation rounds are a rule of protocol revision 4. A chain of an older tuple keeps the predicates its binaries have always
// applied, so a later activation that one of its leaders ordered, legal there, is accepted on replay by this binary too, and refused under
// revision 4 (#1511 final review B1).
func TestALaterActivationIsLegalBeforeRevisionFourOnly(t *testing.T) {
	zero, body, frozen, tr, parent := make([]byte, 32), bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32), bytes.Repeat([]byte{3}, 32), bytes.Repeat([]byte{4}, 32)
	legacy := movingParentAuthority{parent: &parent}
	derived := derivedAuthority{legacy}
	require.False(t, derivedRules(legacy))
	require.True(t, derivedRules(derived))
	const prepared, freeze, commit = uint64(100), uint64(101), uint64(102)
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
	exact := prepared + PrepareActivationFloorRounds
	for _, later := range []uint64{exact + 1, exact + 1000, 1 << 62} {
		p, err := applyHandoffRecord(initialControl(5), rec("prepare", prepared, later), 5, 1, prepared, legacy, nil)
		require.NoError(t, err, "a later Prepare activation %d is legal on an older chain", later)
		_, err = applyHandoffRecord(initialControl(5), rec("prepare", prepared, later), 5, 1, prepared, derived, nil)
		require.ErrorIs(t, err, ErrActivationRound, "and refused under revision 4")
		p.FrozenParent = parent
		endorsed, err := applyHandoffRecord(p, rec("freeze", freeze, later), 5, 1, freeze, legacy, []byte{0xa0})
		require.NoError(t, err)
		committed, err := applyHandoffRecord(endorsed, rec("commit", commit, later+5), 5, 1, commit, legacy, nil)
		require.NoError(t, err, "a later Commit activation is legal on an older chain")
		require.Equal(t, "committed", committed.Phase)
		_, err = applyHandoffRecord(endorsed, rec("commit", commit, later-1), 5, 1, commit, legacy, nil)
		require.ErrorIs(t, err, ErrHandoffRecord, "never before the Prepare's")
	}
	for _, near := range []uint64{prepared, prepared + 8, exact - 1} {
		_, err := applyHandoffRecord(initialControl(5), rec("prepare", prepared, near), 5, 1, prepared, legacy, nil)
		require.ErrorIs(t, err, ErrPrepareActivationFloor, "the floor of an older chain, activation %d", near)
	}
	_, err := applyHandoffRecord(initialControl(5), rec("prepare", prepared, prepared-1), 5, 1, prepared, legacy, nil)
	require.ErrorIs(t, err, ErrHandoffRecord, "below the ordered round")

	// a Commit that moves a Prepare's activation further than the margin needs
	p, err := applyHandoffRecord(initialControl(5), rec("prepare", prepared, exact), 5, 1, prepared, derived, nil)
	require.NoError(t, err)
	p.FrozenParent = parent
	endorsed, err := applyHandoffRecord(p, rec("freeze", freeze, exact), 5, 1, freeze, derived, []byte{0xa0})
	require.NoError(t, err)
	_, err = applyHandoffRecord(endorsed, rec("commit", commit, exact+1), 5, 1, commit, derived, nil)
	require.ErrorIs(t, err, ErrActivationRound, "revision 4")
	committed, err := applyHandoffRecord(endorsed, rec("commit", commit, exact+1), 5, 1, commit, legacy, nil)
	require.NoError(t, err, "an older chain")
	require.Equal(t, "committed", committed.Phase)
}

// The Commit's activation round is a function of the endorsed state and the Commit's own round: one value is admitted at each round, whoever
// leads it, and it is at most PrepareActivationFloorRounds after the Prepare or HandoffActivationMarginRounds after the Commit (protocol
// revision 4).
func TestCommitActivationRoundIsFixedByBlockValidation(t *testing.T) {
	zero, body, frozen, tr, parent := make([]byte, 32), bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32), bytes.Repeat([]byte{3}, 32), bytes.Repeat([]byte{4}, 32)
	auth := derivedAuthority{movingParentAuthority{parent: &parent}}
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
