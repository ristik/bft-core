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
	staged, err := db.StageSuffixReplay(40, 44, replaySet(3, 41, 44))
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
	_, err := db.StageSuffixReplay(40, 44, replaySet(3, 41, 44))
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

// Rounds installed one at a time above the last jump stage their own observation, so a later replay of the next jump continues the same
// reconstruction across them instead of starting a new one above the gap.
func TestSuffixReplayContinuesAcrossContiguousInstalls(t *testing.T) {
	db, store := suffixStore(t, 40, 44)
	_, err := db.StageSuffixReplay(40, 44, replaySet(3, 41, 44))
	require.NoError(t, err)
	ackThrough(t, db, 44)
	require.True(t, store.SuffixBackfill().Complete())

	// The chain advances four rounds one at a time, then jumps again: the jump's replay starts above the installed rounds.
	_, err = db.RecordCheckpointReplayGap(44, 48)
	require.NoError(t, err)
	_, err = db.StageSuffixReplay(48, 49, replaySet(3, 49, 49))
	require.NoError(t, err)
	status := store.SuffixBackfill()
	require.Equal(t, "replayed", status.State)
	require.EqualValues(t, 41, status.From, "the reconstruction still starts at the first unexecuted round")
	require.EqualValues(t, 48, status.Replayed, "the replayed range is clamped to the gap's own end")
	require.EqualValues(t, 48, status.To)

	ackThrough(t, db, 49)
	require.Equal(t, "complete", store.SuffixBackfill().State)
}

// A range that could not be reconstructed is withdrawn: a later replay may not extend a record across the rounds nobody reconstructed.
func TestSuffixReplayIsWithdrawnWhenAReconstructionFails(t *testing.T) {
	db, store := suffixStore(t, 40, 44)
	_, err := db.StageSuffixReplay(40, 44, replaySet(3, 41, 44))
	require.NoError(t, err)
	ackThrough(t, db, 44)
	require.True(t, store.SuffixBackfill().Complete())

	// The next jump's reconstruction fails (no source can prove it), which withdraws the record; the gap stays reported as not
	// reconstructed even though a much later replay succeeds.
	_, err = db.RecordCheckpointReplayGap(44, 60)
	require.NoError(t, err)
	require.NoError(t, store.ClearSuffixReplay())
	_, err = db.StageSuffixReplay(60, 61, replaySet(3, 61, 61))
	require.NoError(t, err)
	status := store.SuffixBackfill()
	require.Equal(t, "pending", status.State)
	require.Zero(t, status.Replayed, "the rounds between the first jump and this one were never reconstructed")
	require.EqualValues(t, 41, status.From)
	require.EqualValues(t, 60, status.To)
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
		_, err := db.StageSuffixReplay(40, 44, set)
		require.ErrorIs(t, err, ErrSuffixReplay, name)
	}
	_, err := db.StageSuffixReplay(44, 40, replaySet(3, 41, 44))
	require.ErrorIs(t, err, ErrSuffixReplay, "a range that runs backwards")
	require.Equal(t, &SuffixBackfillStatus{From: 41, To: 44, State: "pending"}, store.SuffixBackfill())

	// The set's own rules still hold: a hole in the middle is not a reconstruction.
	holed := replaySet(3, 41, 44)
	holed[2] = observation(3, 46)
	_, err = db.StageSuffixReplay(40, 44, holed)
	require.ErrorIs(t, err, ErrReplayGap)
	require.False(t, store.SuffixBackfill().Complete())
}

// A store that never jumped owes nothing, and one that advanced one round at a time has no gap to reconstruct.
func TestSuffixBackfillIsAbsentWithoutAJump(t *testing.T) {
	_, store := suffixStore(t, 40, 40)
	require.Nil(t, store.SuffixBackfill())
	db, store := suffixStore(t, 40, 41)
	require.Nil(t, store.SuffixBackfill(), "an adjacent install executed the round it installed")
	_, err := db.StageSuffixReplay(40, 41, replaySet(3, 41, 41))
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

	_, err = db.StageSuffixReplay(40, 44, replaySet(3, 41, 44))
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
