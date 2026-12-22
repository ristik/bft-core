package storage

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"go.etcd.io/bbolt"

	basetypes "github.com/unicitynetwork/bft-go-base/types"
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

	for round := uint64(103); round <= 106; round++ {
		commit(round)
		ackThrough(t, db, round)
	}
	commitReplayTestBlock(t, db, 2, 108, 106)
	requireOwedReplay(t, db, 2, 106, 2, 108)
	_, err = db.StageSuffixReplay(2, 106, 2, 108, replaySet(2, 107, 108))
	require.NoError(t, err)
	requireWholeRun(t, queued(), 106, 108)
	ackThrough(t, db, 108)
	require.True(t, store.SuffixBackfill().Complete())
}

func commitReplayTestBlock(t *testing.T, db BoltDB, epoch, round, below uint64) {
	t.Helper()
	block := mockExecutedBlock(round, round-1)
	block.BlockData.Epoch = epoch
	block.CommitQc = block.BlockData.Qc
	if below != 0 {
		require.NoError(t, db.CommitBlockReplay(&block, below, []ObservationInput{observation(epoch, round)}))
	} else {
		require.NoError(t, db.CommitBlock(&block, nil, nil, []ObservationInput{observation(epoch, round)}))
	}
}

func requireOwedReplay(t *testing.T, db BoltDB, fromEpoch, below, toEpoch, to uint64) {
	t.Helper()
	gap, err := db.ReadCheckpointReplayGap()
	require.NoError(t, err)
	replay, err := db.SuffixReplay()
	require.NoError(t, err)
	owed, ok := OwedReplay(replay, gap, gap.BelowEpoch, fromEpoch, below, toEpoch, to)
	require.True(t, ok)
	require.Equal(t, SuffixRange{BelowEpoch: fromEpoch, Below: below, ToEpoch: toEpoch, To: to}, owed)
}

// Two jumps separated by real commits, but the first replay has not yet been
// delivered. The live observations are retained behind the gate. They can join
// the second reconstruction without asking a source to retransmit them, but
// the observer must still wait for the first gap.
func TestReplayGapWhileFirstGapStillOpen(t *testing.T) {
	db, commit, queued := gatedStore(t)
	store := &BlockStore{storage: db}
	for round := uint64(61); round <= 65; round++ {
		commit(round)
	}
	commitReplayTestBlock(t, db, 2, 67, 65)
	requireOwedReplay(t, db, 2, 41, 2, 67)
	require.Empty(t, queued())
	require.ErrorIs(t, db.AckObservation(observation(2, 60).ID(), [32]byte{}), ErrSuffixReplay,
		"an acknowledgement cannot move the held-back cursor over the missing first jump")

	replay, err := db.SuffixReplay()
	require.NoError(t, err)
	require.Equal(t, []SuffixSegment{{BelowEpoch: 2, Below: 60, ToEpoch: 2, To: 65}}, replay.Local)
	// Recover only the second jump first. The intervening run joins the
	// pending replay but may not release it before the first gap is filled.
	_, err = db.StageSuffixReplay(2, 65, 2, 67, replaySet(2, 66, 67))
	require.NoError(t, err)
	require.Empty(t, queued())
	require.False(t, store.SuffixBackfill().Complete())
	replay, err = db.SuffixReplay()
	require.NoError(t, err)
	require.Equal(t, &SuffixSegment{BelowEpoch: 2, Below: 60, ToEpoch: 2, To: 67}, replay.Pending)
	_, err = db.StageSuffixReplay(2, 41, 2, 60, replaySet(2, 42, 60))
	require.NoError(t, err)
	requireWholeRun(t, queued(), 41, 67)
	require.False(t, store.SuffixBackfill().Complete())
	ackThrough(t, db, 67)
	require.True(t, store.SuffixBackfill().Complete())
}

// The gap and the observer coverage are part of the durable root boundary.
// Exercise the exact old and new metadata shapes after a reopen. Legacy homes
// with a named, continuously held-back cursor can repair the missing coverage
// without relying on a source to prove the already consumed bridge again.
func TestReplayGapRestartAndLegacyRepair(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		name := "new gap record"
		if legacy {
			name = "old extended gap"
		}
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "rootchain.db")
			db, err := OpenRootBoltStorageWithDurability(path, RootDurability{})
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, db.Close()) })
			require.NoError(t, db.MarkCheckpointFollower([32]byte{1}))
			commitReplayTestBlock(t, db, 2, 41, 0)
			commitReplayTestBlock(t, db, 2, 60, 41)
			_, err = db.StageSuffixReplay(2, 41, 2, 60, replaySet(2, 42, 60))
			require.NoError(t, err)
			ackThrough(t, db, 60)
			for round := uint64(61); round <= 80; round++ {
				commitReplayTestBlock(t, db, 2, round, 0)
				ackThrough(t, db, round)
			}
			commitReplayTestBlock(t, db, 2, 82, 80)
			if legacy {
				// The prior binary extended the physical gap but kept only
				// the initial replay record. It had no local-run metadata.
				raw, err := basetypes.Cbor.Marshal(struct {
					_                 struct{} `cbor:",toarray"`
					BelowEpoch, Below uint64
					ToEpoch, To       uint64
					Pending           *SuffixSegment     `cbor:",omitempty"`
					Tails             []UnverifiedReplay `cbor:",omitempty"`
				}{BelowEpoch: 2, Below: 41, ToEpoch: 2, To: 60})
				require.NoError(t, err)
				current, err := basetypes.Cbor.Marshal(SuffixReplay{BelowEpoch: 2, Below: 41, ToEpoch: 2, To: 60,
					Local: []SuffixSegment{{BelowEpoch: 2, Below: 60, ToEpoch: 2, To: 80}}})
				require.NoError(t, err)
				require.Equal(t, raw, current, "the local-run view does not change the durable suffix encoding")
				require.NoError(t, db.updateRootBoundary(func(_ *bbolt.Tx, meta metadataBucket) error {
					if err := meta.Delete(keyLocalObservationRuns); err != nil {
						return err
					}
					return meta.Put(keySuffixReplay, raw)
				}))
			}
			require.NoError(t, db.Close())
			// Lose the hot replica and reconstruct it from the durable boundary.
			require.NoError(t, os.Remove(chainPath(path)))
			db, err = OpenRootBoltStorageWithDurability(path, RootDurability{})
			require.NoError(t, err)
			store := &BlockStore{storage: db}
			// Check persisted progress before the read-side cursor repair.
			require.NoError(t, db.db.View(func(tx *bbolt.Tx) error {
				var rawReplay SuffixReplay
				if err := basetypes.Cbor.Unmarshal(tx.Bucket(bucketMetadata).Get(keySuffixReplay), &rawReplay); err != nil {
					return err
				}
				want := uint64(80)
				if legacy {
					want = 60
				}
				require.Equal(t, want, rawReplay.To)
				return nil
			}))
			requireOwedReplay(t, db, 2, 80, 2, 82)
			require.False(t, store.SuffixBackfill().Complete())
			_, err = db.StageSuffixReplay(2, 80, 2, 82, replaySet(2, 81, 82))
			require.NoError(t, err)
			ackThrough(t, db, 82)
			require.True(t, store.SuffixBackfill().Complete())
		})
	}
}

// An ordinary root's observer can acknowledge a carried head without first
// reconstructing the skipped observations. Its cursor cannot vouch for them,
// and the normal observation path must stay available.
func TestReplayGapDoesNotTrustOrdinaryRootCursor(t *testing.T) {
	db, store := epochGapStore(t, 2, 41, 60)
	_, err := db.StageSuffixReplay(2, 41, 2, 60, replaySet(2, 42, 60))
	require.NoError(t, err)
	ackThrough(t, db, 60)
	for round := uint64(61); round <= 80; round++ {
		commitReplayTestBlock(t, db, 2, round, 0)
		ackThrough(t, db, round)
	}
	commitReplayTestBlock(t, db, 2, 82, 80)
	requireOwedReplay(t, db, 2, 60, 2, 82)
	require.False(t, store.SuffixBackfill().Complete())
	require.NoError(t, db.AckObservation(observation(2, 82).ID(), [32]byte{}))
	replay, err := db.SuffixReplay()
	require.NoError(t, err)
	require.EqualValues(t, 60, replay.To)
	require.Empty(t, replay.Local)
	require.False(t, store.SuffixBackfill().Complete())
}
