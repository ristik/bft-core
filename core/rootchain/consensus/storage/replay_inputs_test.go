package storage

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// observation is one committed EVM observation of a replay set: the round of the committing root block and the certified EVM block it carried.
func observation(epoch, round uint64) ObservationInput {
	return ObservationInput{RootEpoch: epoch, RootRound: round, ParentRound: round - 1,
		BlockHash: [32]byte{byte(round)}, StateRoot: [32]byte{byte(round), 0xaa}}
}

// An archive's replay inputs are staged into the observer's own durable queue ahead of the live ones, in commit order, and consumed by the
// same acknowledgement the live observer uses. A resumed import stages the same set again without queueing it twice.
func TestReplayInputsAreStagedInTheObserverQueueInCommitOrder(t *testing.T) {
	db, err := NewBoltStorage(filepath.Join(t.TempDir(), "rootchain.db"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })

	var in []ObservationInput
	for round := uint64(8); round <= 12; round++ {
		in = append(in, observation(3, round))
	}
	staged, err := db.StageObservations(in)
	require.NoError(t, err)
	require.Equal(t, 5, staged)

	pending, cur, err := db.PendingObservations(64)
	require.NoError(t, err)
	require.False(t, cur.Set)
	require.Equal(t, in, pending, "the staged observations are queued oldest first, exactly as committed")

	// A crash after staging and a restarted import: the same set stages nothing new and disturbs nothing.
	again, err := db.StageObservations(in)
	require.NoError(t, err)
	require.Zero(t, again)

	// The observer acknowledges them one by one, as it does live ones; the queue drains in commit order.
	for _, o := range in {
		require.NoError(t, db.AckObservation(o.ID(), [32]byte{}))
	}
	pending, cur, err = db.PendingObservations(64)
	require.NoError(t, err)
	require.Empty(t, pending)
	require.True(t, cur.Set)
	require.Equal(t, in[len(in)-1].ID(), cur.ID)

	// An interrupted backfill resumes at the range it stopped at: staging what is left is accepted, and what the observer already passed
	// is refused instead of replayed out of order.
	rest := []ObservationInput{observation(3, 13), observation(3, 14)}
	staged, err = db.StageObservations(rest)
	require.NoError(t, err)
	require.Equal(t, 2, staged)
	_, err = db.StageObservations(in[:1])
	require.ErrorIs(t, err, ErrReplayApplied)
}

// A replay that skips a committed round, repeats a round with another block, or runs backwards is refused: the observer may not be fed a
// history the chain did not have.
func TestReplayInputsRefuseAGapOrASubstitution(t *testing.T) {
	db, err := NewBoltStorage(filepath.Join(t.TempDir(), "rootchain.db"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })

	t.Run("an omitted middle observation", func(t *testing.T) {
		_, err := db.StageObservations([]ObservationInput{observation(3, 8), observation(3, 10)})
		require.ErrorIs(t, err, ErrReplayGap)
		require.Contains(t, err.Error(), "child of round 9")
	})

	t.Run("one block carrying two state roots", func(t *testing.T) {
		// Two boundaries may freeze the same EVM block; that block's certified state cannot then differ.
		repeat := observation(3, 10)
		repeat.BlockHash = observation(3, 9).BlockHash
		repeat.StateRoot = [32]byte{0xee}
		_, err := db.StageObservations([]ObservationInput{observation(3, 8), observation(3, 9), repeat})
		require.ErrorIs(t, err, ErrReplayBounds)
	})

	t.Run("the same round twice with another block", func(t *testing.T) {
		other := observation(3, 9)
		other.BlockHash = [32]byte{0x77}
		other.StateRoot = [32]byte{0x77}
		_, err := db.StageObservations([]ObservationInput{observation(3, 9), other})
		require.ErrorIs(t, err, ErrReplayBounds)
	})

	t.Run("rounds running backwards", func(t *testing.T) {
		_, err := db.StageObservations([]ObservationInput{observation(3, 9), observation(3, 8)})
		require.ErrorIs(t, err, ErrReplayBounds)
	})

	t.Run("an observation with no certified block", func(t *testing.T) {
		hole := observation(3, 8)
		hole.BlockHash = [32]byte{}
		_, err := db.StageObservations([]ObservationInput{hole})
		require.ErrorIs(t, err, ErrReplayBounds)
	})

	t.Run("a set longer than one replay stages", func(t *testing.T) {
		long := make([]ObservationInput, MaxReplayInputs+1)
		for i := range long {
			long[i] = observation(3, uint64(i+1))
		}
		_, err := db.StageObservations(long)
		require.ErrorIs(t, err, ErrReplayBounds)
	})
}

// The replay input set a producer writes is what an importer reads back, and the position it claims must be its last input.
func TestReplayInputsRoundTrip(t *testing.T) {
	in := ReplayInputs{Inputs: []ObservationInput{observation(4, 20), observation(4, 21), observation(5, 1)}}
	in.Epoch, in.Round = 5, 1
	raw, err := in.Encode()
	require.NoError(t, err)
	got, err := DecodeReplayInputs(raw)
	require.NoError(t, err)
	require.Equal(t, in, got)

	in.Round = 7
	raw, err = in.Encode()
	require.NoError(t, err)
	_, err = DecodeReplayInputs(raw)
	require.ErrorIs(t, err, ErrReplayBounds, "a set that claims another position than its last input is refused")
}

// The acknowledged cursor is a position, not a key: once (epoch, round) is acknowledged, a staged observation of that round is refused
// whatever block hash it names, and a second observation of a queued position with another block is refused too. Otherwise a set could feed
// the observer the same round twice.
func TestTheAcknowledgedPositionCannotBeStagedAgainWithAnotherBlock(t *testing.T) {
	db, err := NewBoltStorage(filepath.Join(t.TempDir(), "rootchain.db"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })

	first := observation(3, 20)
	_, err = db.StageObservations([]ObservationInput{first})
	require.NoError(t, err)

	// The same position with a lexicographically greater block hash, while the first is still queued.
	greater := first
	greater.BlockHash = [32]byte{0xff}
	greater.StateRoot = [32]byte{0xfe}
	_, err = db.StageObservations([]ObservationInput{greater})
	require.ErrorIs(t, err, ErrReplayBounds)
	require.Contains(t, err.Error(), "already queued with block")

	// Acknowledged: the same position is behind the cursor, whatever hash it names.
	require.NoError(t, db.AckObservation(first.ID(), [32]byte{}))
	_, err = db.StageObservations([]ObservationInput{greater})
	require.ErrorIs(t, err, ErrReplayApplied)
	_, err = db.StageObservations([]ObservationInput{first})
	require.ErrorIs(t, err, ErrReplayApplied)
}

// An object too large to be a bounded set is refused before its CBOR is allocated: the element count check cannot be the first one, or the
// bound would be applied after paying for the allocation it exists to avoid.
func TestDecodeReplayInputsRefusesAnOversizedObjectBeforeAllocating(t *testing.T) {
	raw := make([]byte, MaxReplayInputs*maxObservationBytes+1)
	_, err := DecodeReplayInputs(raw)
	require.ErrorIs(t, err, ErrReplayBounds)
	require.Contains(t, err.Error(), "more than", "the size bound, not the CBOR decoder, refuses it")

	// One byte short of the bound is decoded, and then refused by the element bound (it is not one observation): the two checks cover
	// different faults and neither replaces the other.
	small := make([]byte, MaxReplayInputs*maxObservationBytes)
	_, err = DecodeReplayInputs(small)
	require.ErrorIs(t, err, ErrReplayBounds)
}

// Review round 5, P3: a set's byte bound is fixed, and every observation carries a QC with one signature per signer, so a large committee
// pages in smaller sets instead of failing on the bound for good. A small committee keeps the full replay bound.
func TestReplayChunkShrinksWithTheCommittee(t *testing.T) {
	require.Equal(t, MaxReplayInputs, ReplayChunkFor(4))
	require.Equal(t, MaxReplayInputs, ReplayChunkFor(0))
	large := ReplayChunkFor(256)
	require.Less(t, large, MaxReplayInputs)
	require.LessOrEqual(t, large*(observationOverhead+signerBytes*256), MaxReplayInputs*maxObservationBytes, "a full chunk fits the set bound")
	require.GreaterOrEqual(t, ReplayChunkFor(1<<20), 1)
}
