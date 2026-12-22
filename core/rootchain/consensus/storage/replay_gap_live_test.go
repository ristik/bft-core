package storage

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// After the first gap has been reconstructed, live commits and acknowledgements
// are durable evidence of the intervening history. A later short jump must not
// ask a source to export those already acknowledged observations again.
func TestReplayGapAfterConsumedLiveStretch(t *testing.T) {
	db, commit, queued := gatedStore(t)
	store := &BlockStore{storage: db}
	_, err := db.StageSuffixReplay(2, 41, 2, 60, replaySet(2, 42, 60))
	require.NoError(t, err)
	ackThrough(t, db, 60)
	require.True(t, store.SuffixBackfill().Complete())

	// Use a short history limit to simulate the source's bounded export window.
	oldLimit := observationHistoryLimit
	observationHistoryLimit = 8
	t.Cleanup(func() { observationHistoryLimit = oldLimit })
	for round := uint64(61); round <= 100; round++ {
		commit(round)
		ackThrough(t, db, round)
	}
	history, err := db.ObservationHistory(2, 61, 2, 100, MaxReplayInputs)
	require.NoError(t, err)
	require.Len(t, history, 8)
	require.EqualValues(t, 93, history[0].RootRound, "neither a bounded source nor this store retains the whole intervening history")

	head := mockExecutedBlock(102, 101)
	head.BlockData.Epoch = 2
	head.CommitQc = head.BlockData.Qc
	require.NoError(t, db.CommitBlockReplay(&head, 100, []ObservationInput{observation(2, 102)}))
	gap, err := db.ReadCheckpointReplayGap()
	require.NoError(t, err)
	require.EqualValues(t, 41, gap.Below, "the first physical execution gap remains recorded")
	replay, err := db.SuffixReplay()
	require.NoError(t, err)
	owed, ok := OwedReplay(replay, gap, gap.BelowEpoch, 2, 100, 2, 102)
	require.True(t, ok)
	require.Equal(t, SuffixRange{BelowEpoch: 2, Below: 100, ToEpoch: 2, To: 102}, owed)
	require.False(t, store.SuffixBackfill().Complete(), "the new jump is genuinely owed")
	require.Empty(t, queued(), "the head is held behind the missing observation")

	// The source can supply only these two newly missing rounds.
	_, err = db.StageSuffixReplay(2, 100, 2, 102, replaySet(2, 101, 102))
	require.NoError(t, err)
	requireWholeRun(t, queued(), 100, 102)
	require.False(t, store.SuffixBackfill().Complete(), "staging alone does not consume the duties")
	ackThrough(t, db, 102)
	require.True(t, store.SuffixBackfill().Complete())
}
