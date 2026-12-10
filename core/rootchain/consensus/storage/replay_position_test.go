package storage

import (
	"errors"
	"path/filepath"
	"sync/atomic"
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

// The head and the replay position it implies are one commit: a crash between them - injected here inside the transaction, after the block is
// written - leaves neither durable, so a restart cannot report a head reached over unexecuted rounds as continuously replayed. Without the
// fault both are durable, and both survive a reopen.
func TestCheckpointRootWriteCommitsTheReplayGapAtomically(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rootchain.db")
	db, err := NewBoltStorage(path)
	require.NoError(t, err)
	head := mockExecutedBlock(102, 103)
	head.CommitQc = head.BlockData.Qc

	var crash atomic.Bool
	crash.Store(true)
	replayGapFault = func() error {
		if crash.Load() {
			return errors.New("injected crash before the replay position was written")
		}
		return nil
	}
	t.Cleanup(func() { replayGapFault = nil })

	require.ErrorContains(t, db.WriteRootReplay(&head, 41), "injected crash")
	blocks, err := db.LoadBlocks()
	require.NoError(t, err)
	require.Empty(t, blocks, "a head must not be durable when the position it implies is not")
	gap, err := db.ReadCheckpointReplayGap()
	require.NoError(t, err)
	require.Nil(t, gap)

	crash.Store(false)
	require.NoError(t, db.WriteRootReplay(&head, 41))
	blocks, err = db.LoadBlocks()
	require.NoError(t, err)
	require.Len(t, blocks, 1)
	require.Equal(t, uint64(102), blocks[0].GetRound())
	gap, err = db.ReadCheckpointReplayGap()
	require.NoError(t, err)
	require.NotNil(t, gap)
	require.Equal(t, uint64(41), gap.Below)
	require.Equal(t, uint64(102), gap.Round)

	require.NoError(t, db.Close())
	db, err = NewBoltStorage(path)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	blocks, err = db.LoadBlocks()
	require.NoError(t, err)
	require.Len(t, blocks, 1)
	gap, err = db.ReadCheckpointReplayGap()
	require.NoError(t, err)
	require.NotNil(t, gap, "the position committed with the head must survive a reopen")
	require.Equal(t, uint64(41), gap.Below)
}

// An adjacent install carries the store to the next round with nothing to record: the head is durable and no gap appears.
func TestCheckpointRootWriteWithoutAGapRecordsNothing(t *testing.T) {
	db, err := NewBoltStorage(filepath.Join(t.TempDir(), "rootchain.db"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	head := mockExecutedBlock(42, 43)
	head.CommitQc = head.BlockData.Qc
	require.NoError(t, db.WriteRootReplay(&head, 41))
	blocks, err := db.LoadBlocks()
	require.NoError(t, err)
	require.Len(t, blocks, 1)
	gap, err := db.ReadCheckpointReplayGap()
	require.NoError(t, err)
	require.Nil(t, gap)
}

// The observation-bearing root write (the recovery head that carries shard observations) is one commit with the position too: a crash inside it
// leaves neither, and the store refuses a head it cannot record a position with rather than writing the head alone.
func TestCheckpointObservedRootWriteIsAtomicWithTheReplayGap(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rootchain.db")
	db, err := NewBoltStorage(path)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	head := mockExecutedBlock(102, 103)
	head.CommitQc = head.BlockData.Qc
	obs := []ObservationInput{{RootEpoch: 1, RootRound: 102, ParentRound: 101, ShardRound: 7}}

	var crash atomic.Bool
	crash.Store(true)
	replayGapFault = func() error {
		if crash.Load() {
			return errors.New("injected crash before the replay position was written")
		}
		return nil
	}
	t.Cleanup(func() { replayGapFault = nil })

	require.ErrorContains(t, db.CommitBlockReplay(&head, 41, obs), "injected crash")
	blocks, err := db.LoadBlocks()
	require.NoError(t, err)
	require.Empty(t, blocks)
	gap, err := db.ReadCheckpointReplayGap()
	require.NoError(t, err)
	require.Nil(t, gap)

	crash.Store(false)
	require.NoError(t, db.CommitBlockReplay(&head, 41, obs))
	blocks, err = db.LoadBlocks()
	require.NoError(t, err)
	require.Len(t, blocks, 1)
	gap, err = db.ReadCheckpointReplayGap()
	require.NoError(t, err)
	require.NotNil(t, gap)
	require.Equal(t, uint64(41), gap.Below)
}
