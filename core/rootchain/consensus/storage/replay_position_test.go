package storage

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// A store that installed a head over rounds it did not execute keeps that fact: the contiguous position stops at the round it stood at, a later
// adjacent install does not clear it, and a reopen reports the same position instead of the head it installed.
func TestCheckpointReplayGapIsDurableAndSticky(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rootchain.db")
	db, err := NewBoltStorage(path)
	require.NoError(t, err)
	gap, err := db.RecordCheckpointReplayGap(41, 102)
	require.NoError(t, err)
	require.Equal(t, uint64(41), gap.Below)
	require.Equal(t, uint64(102), gap.Round)
	require.EqualValues(t, 1, gap.Gaps)

	// An adjacent recovery after the gap is progress from the installed head, not proof of the rounds the gap left out.
	gap, err = db.RecordCheckpointReplayGap(102, 103)
	require.NoError(t, err)
	require.Equal(t, uint64(41), gap.Below, "an adjacent install must not advance the contiguous position past a gap")
	require.Equal(t, uint64(102), gap.Round)
	require.EqualValues(t, 1, gap.Gaps)

	// A second jump is counted, and the first unexecuted round still names the position.
	gap, err = db.RecordCheckpointReplayGap(103, 140)
	require.NoError(t, err)
	require.Equal(t, uint64(41), gap.Below)
	require.Equal(t, uint64(140), gap.Round)
	require.EqualValues(t, 2, gap.Gaps)
	gap, err = db.RecordCheckpointReplayGap(103, 140)
	require.NoError(t, err)
	require.EqualValues(t, 2, gap.Gaps, "recording the same jump twice counts once")

	require.NoError(t, db.Close())
	db, err = NewBoltStorage(path)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	reopened, err := db.ReadCheckpointReplayGap()
	require.NoError(t, err)
	require.NotNil(t, reopened, "the recorded position must survive a reopen")
	require.Equal(t, uint64(41), reopened.Below)
	require.Equal(t, uint64(140), reopened.Round)
	require.EqualValues(t, 2, reopened.Gaps)
}

// A store that only ever executed what it installed records nothing: its committed round is its contiguous round.
func TestCheckpointReplayGapAbsentForContiguousProgress(t *testing.T) {
	db, err := NewBoltStorage(filepath.Join(t.TempDir(), "rootchain.db"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	gap, err := db.ReadCheckpointReplayGap()
	require.NoError(t, err)
	require.Nil(t, gap)
	for _, install := range [][2]uint64{{41, 42}, {42, 43}, {43, 50}} {
		if install[1] == install[0]+1 {
			gap, err = db.RecordCheckpointReplayGap(install[0], install[1])
			require.NoError(t, err)
			require.Nil(t, gap, "adjacent install %d->%d is contiguous progress", install[0], install[1])
		}
	}
	gap, err = db.RecordCheckpointReplayGap(43, 50)
	require.NoError(t, err)
	require.NotNil(t, gap)
	require.Equal(t, uint64(43), gap.Below)
}
