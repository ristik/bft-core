package storage

import (
	"log/slog"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
)

// suffixStore is a store with a durable replay gap, the way a checkpoint follower records one when a peer's commit QC carries it over rounds
// it never executed. The tree is not needed for the suffix accounting: the gap, the replay record and the observer's cursor are the store's.
func suffixStore(t *testing.T, below, round uint64) (BoltDB, *BlockStore) {
	t.Helper()
	db, err := NewBoltStorage(filepath.Join(t.TempDir(), "rootchain.db"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	if round > below+1 {
		_, err = db.RecordCheckpointReplayGap(below, round)
		require.NoError(t, err)
	}
	return db, &BlockStore{storage: db, log: slog.New(slog.DiscardHandler)}
}

func replaySet(epoch, from, to uint64) []ObservationInput {
	var out []ObservationInput
	for round := from; round <= to; round++ {
		out = append(out, observation(epoch, round))
	}
	return out
}

// ackThrough consumes the observer's queue up to a round, as the VR observer does: oldest first, one entry at a time.
func ackThrough(t *testing.T, db BoltDB, round uint64) {
	t.Helper()
	for {
		pending, _, err := db.PendingObservations(64)
		require.NoError(t, err)
		if len(pending) == 0 {
			return
		}
		for _, o := range pending {
			if o.RootRound > round {
				return
			}
			require.NoError(t, db.AckObservation(o.ID(), [32]byte{0x01}))
		}
	}
}

// A jump's gap is not the observer's history being complete, and a consumed head is not the gap being closed: the reconstruction closes
// only when every round of the gap was replayed from certificates AND consumed in order.
func TestSuffixBackfillClosesOnlyWhatWasReplayedAndConsumed(t *testing.T) {
	db, store := suffixStore(t, 40, 44)
	require.Equal(t, &SuffixBackfillStatus{From: 41, To: 44, State: "pending"}, store.SuffixBackfill(), "a jumped follower owes the whole range")

	// The head's own observation is queued by the install and consumed: that is exactly the gap, never its reconstruction.
	_, err := db.StageObservations(replaySet(3, 44, 44))
	require.NoError(t, err)
	ackThrough(t, db, 44)
	require.Equal(t, &SuffixBackfillStatus{From: 41, To: 44, State: "pending"}, store.SuffixBackfill(),
		"consuming the head does not account for the rounds below it")

	// The certified replay of the range is staged with the record that names it.
	db, store = suffixStore(t, 40, 44)
	staged, err := db.StageSuffixReplay(3, 40, 3, 44, replaySet(3, 41, 44))
	require.NoError(t, err)
	require.Equal(t, 4, staged)
	require.Equal(t, &SuffixBackfillStatus{From: 41, To: 44, Replayed: 44, State: "replayed"}, store.SuffixBackfill())

	ackThrough(t, db, 42)
	require.Equal(t, &SuffixBackfillStatus{From: 41, To: 44, Replayed: 44, Consumed: 42, State: "replayed"}, store.SuffixBackfill())
	require.False(t, store.SuffixBackfill().Complete())
	require.EqualValues(t, 43, store.SuffixBackfill().Next())

	ackThrough(t, db, 44)
	require.Equal(t, &SuffixBackfillStatus{From: 41, To: 44, Replayed: 44, Consumed: 44, State: "complete"}, store.SuffixBackfill())
	require.True(t, store.SuffixBackfill().Complete())
}

// A later jump extends the same reconstruction: the covered prefix stays covered, and the duty is backfilling again for the new rounds.
func TestSuffixBackfillFollowsALaterJump(t *testing.T) {
	db, store := suffixStore(t, 40, 44)
	_, err := db.StageSuffixReplay(3, 40, 3, 44, replaySet(3, 41, 44))
	require.NoError(t, err)
	ackThrough(t, db, 44)
	require.True(t, store.SuffixBackfill().Complete())

	_, err = db.RecordCheckpointReplayGap(44, 48)
	require.NoError(t, err)
	status := store.SuffixBackfill()
	require.Equal(t, uint64(41), status.From, "the first unexecuted round never moves")
	require.Equal(t, uint64(48), status.To, "the range grows with the new head")
	require.EqualValues(t, 44, status.Replayed)
	require.EqualValues(t, 44, status.Consumed)
	require.False(t, status.Complete(), "the rounds the second jump passed over are still owed")
	require.EqualValues(t, 45, status.Next())
}

// A replay that starts where the record ends continues the same reconstruction: the rounds installed above the covered range are owed again,
// because a head that arrived on its own is not the observer's history.
func TestSuffixReplayContinuesWhereTheRecordEnds(t *testing.T) {
	db, store := suffixStore(t, 40, 44)
	_, err := db.StageSuffixReplay(3, 40, 3, 44, replaySet(3, 41, 44))
	require.NoError(t, err)
	ackThrough(t, db, 44)
	require.True(t, store.SuffixBackfill().Complete())

	// The chain jumped again to 48 while the reconstruction stood at 44: the retry covers (44,48] and continues the record.
	_, err = db.RecordCheckpointReplayGap(44, 48)
	require.NoError(t, err)
	_, err = db.StageSuffixReplay(3, 44, 3, 48, replaySet(3, 45, 48))
	require.NoError(t, err)
	status := store.SuffixBackfill()
	require.Equal(t, "replayed", status.State)
	require.EqualValues(t, 41, status.From, "the reconstruction still starts at the first unexecuted round")
	require.EqualValues(t, 48, status.Replayed)
	require.EqualValues(t, 48, status.To)

	ackThrough(t, db, 48)
	require.Equal(t, "complete", store.SuffixBackfill().State)
}

// A continuation is not bound to one epoch: the record keeps the position it starts after and the position it reaches, so a reconstruction
// that crosses an epoch boundary still continues the one below it.
func TestSuffixReplayContinuesAcrossAnEpochBoundary(t *testing.T) {
	db, store := suffixStore(t, 40, 44)
	_, err := db.StageSuffixReplay(2, 40, 2, 44, replaySet(2, 41, 44))
	require.NoError(t, err)
	ackThrough(t, db, 44)
	require.True(t, store.SuffixBackfill().Complete())

	_, err = db.RecordCheckpointReplayGap(44, 48)
	require.NoError(t, err)
	set := append(replaySet(2, 45, 46), observation(3, 47), observation(3, 48))
	_, err = db.StageSuffixReplay(2, 44, 3, 48, set)
	require.NoError(t, err)
	replay, err := store.SuffixReplay()
	require.NoError(t, err)
	require.EqualValues(t, 2, replay.BelowEpoch)
	require.EqualValues(t, 40, replay.Below)
	require.EqualValues(t, 3, replay.ToEpoch)
	require.EqualValues(t, 48, replay.To)
	require.EqualValues(t, 48, store.SuffixBackfill().Replayed)
}

// A replay that does not continue the covered range replaces the record: the rounds between them were not reconstructed, so the gap stays
// reported as not reconstructed however much is covered above it.
func TestSuffixReplayReplacesARecordItDoesNotContinue(t *testing.T) {
	db, store := suffixStore(t, 40, 44)
	_, err := db.StageSuffixReplay(3, 40, 3, 44, replaySet(3, 41, 44))
	require.NoError(t, err)
	ackThrough(t, db, 44)
	require.True(t, store.SuffixBackfill().Complete())

	// The next reconstruction starts above the covered range: the record may not join the two, and what was covered stays reported as one
	// range it does not start at.
	_, err = db.RecordCheckpointReplayGap(44, 60)
	require.NoError(t, err)
	_, err = db.StageSuffixReplay(3, 60, 3, 61, replaySet(3, 61, 61))
	require.NoError(t, err)
	status := store.SuffixBackfill()
	require.Equal(t, "pending", status.State)
	require.Zero(t, status.Replayed, "the rounds between the first jump and this one were never reconstructed")
	require.EqualValues(t, 41, status.From)
	require.EqualValues(t, 60, status.To)
}

// A reconstruction of rounds the observer's cursor already passed is retained, not queued again: the head a jump installed was staged and
// acknowledged, so the rounds below it cannot go back into the queue, but the record's claim is only honest if the store keeps them.
func TestSuffixReplayRetainsTheRoundsTheCursorPassed(t *testing.T) {
	db, store := suffixStore(t, 40, 44)
	_, err := db.StageObservations(replaySet(3, 44, 44))
	require.NoError(t, err)
	ackThrough(t, db, 44)

	_, err = db.StageSuffixReplay(3, 40, 3, 44, replaySet(3, 41, 44))
	require.NoError(t, err)
	pending, _, err := db.PendingObservations(64)
	require.NoError(t, err)
	require.Empty(t, pending, "an acknowledged round is not fed to the observer twice")
	history, err := db.ObservationHistory(3, 41, 3, 44, 16)
	require.NoError(t, err)
	require.Len(t, history, 4, "every reconstructed round below the cursor is retained")
	for i, o := range history {
		require.EqualValues(t, 41+uint64(i), o.RootRound)
	}
	require.Equal(t, "complete", store.SuffixBackfill().State)
}

// A reconstruction may cover the gap exactly and nothing else: a set that starts late, ends past the head, or names no round is refused
// before anything is written, and the store keeps reporting the whole range.
func TestSuffixReplayIsBoundedToTheGap(t *testing.T) {
	db, store := suffixStore(t, 40, 44)
	for name, set := range map[string][]ObservationInput{
		"starts past the first unexecuted round": replaySet(3, 42, 44),
		"ends past the head the jump installed":  replaySet(3, 41, 45),
		"ends below the head":                    replaySet(3, 41, 43),
		"empty":                                  nil,
	} {
		_, err := db.StageSuffixReplay(3, 40, 3, 44, set)
		require.ErrorIs(t, err, ErrSuffixReplay, name)
	}
	_, err := db.StageSuffixReplay(3, 44, 3, 40, replaySet(3, 41, 44))
	require.ErrorIs(t, err, ErrSuffixReplay, "a range that runs backwards")
	require.Equal(t, &SuffixBackfillStatus{From: 41, To: 44, State: "pending"}, store.SuffixBackfill())

	// The set's own rules still hold: a hole in the middle is not a reconstruction.
	holed := replaySet(3, 41, 44)
	holed[2] = observation(3, 46)
	_, err = db.StageSuffixReplay(3, 40, 3, 44, holed)
	require.ErrorIs(t, err, ErrReplayGap)
	require.False(t, store.SuffixBackfill().Complete())
}

// A store that never jumped owes nothing, and one that advanced one round at a time has no gap to reconstruct.
func TestSuffixBackfillIsAbsentWithoutAJump(t *testing.T) {
	_, store := suffixStore(t, 40, 40)
	require.Nil(t, store.SuffixBackfill())
	db, store := suffixStore(t, 40, 41)
	require.Nil(t, store.SuffixBackfill(), "an adjacent install executed the round it installed")
	_, err := db.StageSuffixReplay(3, 40, 3, 41, replaySet(3, 41, 41))
	require.NoError(t, err)
	require.Nil(t, store.SuffixBackfill())
}

// The duty reads the reconstruction, not the gap record: the same store is backfilling while the range is partly owed and reconstructed
// once it is consumed.
func TestVRDutyReadsTheSuffixBackfill(t *testing.T) {
	vr, err := rootregistry.RootState{Backoff: vrBackoffOf(), Acknowledged: [32]byte{0x01}}.Encode()
	require.NoError(t, err)
	db, store := suffixStore(t, 40, 44)

	got := VRDuty(vr, &VRObservation{Gap: store.CheckpointReplayGap(), Backfill: store.SuffixBackfill()})
	require.Equal(t, DutyBackfilling, got.State)
	require.Equal(t, &DutyRange{From: 41, To: 44}, got.Missing)

	_, err = db.StageSuffixReplay(3, 40, 3, 44, replaySet(3, 41, 44))
	require.NoError(t, err)
	got = VRDuty(vr, &VRObservation{Gap: store.CheckpointReplayGap(), Backfill: store.SuffixBackfill()})
	require.Equal(t, DutyBackfilling, got.State, "staged is not consumed")
	require.Equal(t, &DutyRange{From: 41, To: 44}, got.Missing)
	require.Contains(t, got.Detail, "the certified replay covers them through round 44")

	ackThrough(t, db, 43)
	got = VRDuty(vr, &VRObservation{Gap: store.CheckpointReplayGap(), Backfill: store.SuffixBackfill()})
	require.Equal(t, DutyBackfilling, got.State)
	require.Equal(t, &DutyRange{From: 44, To: 44}, got.Missing, "the report names the round still owed")

	ackThrough(t, db, 44)
	got = VRDuty(vr, &VRObservation{Gap: store.CheckpointReplayGap(), Backfill: store.SuffixBackfill()})
	require.Equal(t, DutyReconstructed, got.State, got.Detail)
	require.Nil(t, got.Missing)
}
