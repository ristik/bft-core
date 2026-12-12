package storage

import (
	"bytes"
	"log/slog"
	"path/filepath"
	"testing"

	"go.etcd.io/bbolt"

	"github.com/stretchr/testify/require"

	basetypes "github.com/unicitynetwork/bft-go-base/types"

	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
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

// The range an install owes is decided by what the reconstruction covers and by the gap, never by the round the install stands at: a failed
// attempt is retried whole, and a head handed over one round at a time owes the same range as a jump.
func TestOwedReplayNamesTheRangeAReconstructionStillOwes(t *testing.T) {
	gap := &CheckpointReplayGap{Below: 41, Round: 200, Gaps: 1, Last: 41, BelowEpoch: 2}
	for _, tc := range []struct {
		name    string
		replay  *SuffixReplay
		gap     *CheckpointReplayGap
		gapEp   uint64
		below   uint64
		headEp  uint64
		head    uint64
		owed    bool
		want    SuffixRange
		because string
	}{
		{
			name: "a first attempt failed: the whole gap is owed, from its start",
			gap:  gap, gapEp: 2, below: 200, headEp: 2, head: 260, owed: true,
			want:    SuffixRange{BelowEpoch: 2, Below: 41, ToEpoch: 2, To: 260},
			because: "a failed attempt leaves the record where it was, so the next install retries the rounds it still owes",
		},
		{
			name: "a first attempt failed and the head is one round above the last install: the gap is still owed",
			gap:  gap, gapEp: 2, below: 200, headEp: 2, head: 201, owed: true,
			want:    SuffixRange{BelowEpoch: 2, Below: 41, ToEpoch: 2, To: 201},
			because: "an adjacent install above an unreconstructed gap does not account for the rounds below it",
		},
		{
			name:   "a reconstruction continues the gap: only what lies above it is owed",
			replay: &SuffixReplay{BelowEpoch: 2, Below: 41, ToEpoch: 2, To: 240}, gap: gap, gapEp: 2, below: 240, headEp: 2, head: 300, owed: true,
			want: SuffixRange{BelowEpoch: 2, Below: 240, ToEpoch: 2, To: 300},
		},
		{
			name:   "a round installed one at a time above the reconstruction is owed again",
			replay: &SuffixReplay{BelowEpoch: 2, Below: 41, ToEpoch: 2, To: 240}, gap: gap, gapEp: 2, below: 240, headEp: 2, head: 241, owed: true,
			want: SuffixRange{BelowEpoch: 2, Below: 240, ToEpoch: 2, To: 241},
		},
		{
			name:   "a reconstruction that reaches the head owes nothing",
			replay: &SuffixReplay{BelowEpoch: 2, Below: 41, ToEpoch: 2, To: 240}, gap: gap, gapEp: 2, below: 240, headEp: 2, head: 240,
		},
		{
			name:   "a reconstruction that starts above the gap does not account for the rounds below it",
			replay: &SuffixReplay{BelowEpoch: 2, Below: 150, ToEpoch: 2, To: 240}, gap: gap, gapEp: 2, below: 240, headEp: 2, head: 260, owed: true,
			want: SuffixRange{BelowEpoch: 2, Below: 41, ToEpoch: 2, To: 260},
		},
		{
			name: "a gap whose epoch was not recorded is reported, not guessed",
			gap:  gap, gapEp: 0, below: 200, headEp: 2, head: 260,
		},
		{
			name: "a gap that starts in an earlier epoch is reconstructed from that epoch",
			gap:  &CheckpointReplayGap{Below: 41, Round: 200, Gaps: 1, Last: 41, BelowEpoch: 1}, gapEp: 1, below: 200, headEp: 3, head: 260, owed: true,
			want: SuffixRange{BelowEpoch: 1, Below: 41, ToEpoch: 3, To: 260},
		},
		{
			name:  "an adjacent install with no gap owes nothing",
			below: 41, headEp: 2, head: 42,
		},
		{
			name:  "a jump whose gap is not recorded owes from the round this store stands at",
			below: 41, headEp: 2, head: 60, owed: true,
			want: SuffixRange{BelowEpoch: 2, Below: 41, ToEpoch: 2, To: 60},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, owed := OwedReplay(tc.replay, tc.gap, tc.gapEp, 2, tc.below, tc.headEp, tc.head)
			require.Equal(t, tc.owed, owed, tc.because)
			require.Equal(t, tc.want, got, tc.because)
		})
	}
}

// The observer may consume only up to what a certified reconstruction covers: the head an install queues above an unreconstructed gap is held
// back, so the derived history is never built on a hole, and the rounds are released in order once a replay covers them (review #1591b P1-2).
// What is queued above the reach is bounded by a window (TestAGatedStoreOwesTheRoundsPastTheWindowAndKeepsTheirAnchor), so a follower whose
// sources never answer does not grow its queue by one observation per committed round (R2-P2), and a store whose gap is covered observes
// exactly as before (R2-P1).
func TestTheObserverConsumesOnlyUpToTheReconstructedRange(t *testing.T) {
	db, err := NewBoltStorage(filepath.Join(t.TempDir(), "rootchain.db"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	// The hold applies to a store started from a checkpoint: it is the one that reconstructs the rounds its jumps passed over.
	require.NoError(t, db.MarkCheckpointFollower([32]byte{0x01}))

	head := mockExecutedBlock(41, 42)
	head.BlockData.Epoch = 2
	head.CommitQc = head.BlockData.Qc
	require.NoError(t, db.WriteBlock(&head, true))
	_, err = db.RecordCheckpointReplayGap(41, 60)
	require.NoError(t, err)
	// An install queues under the same reach the commit path reads.
	appendObs := func(in ...ObservationInput) error {
		return db.db.Update(func(tx *bbolt.Tx) error {
			reach, err := observationReachTx(tx)
			if err != nil {
				return err
			}
			return appendObservationsTx(tx.Bucket(bucketMetadata), reach, in)
		})
	}
	queued := func() []ObservationInput {
		t.Helper()
		out, _, err := db.PendingObservations(64)
		require.NoError(t, err)
		return out
	}
	// The installs that jumped queued their own heads: rounds above a gap nothing has reconstructed. The observer cannot reach them until
	// the reconstruction stages the rounds below them, from the certificates.
	require.NoError(t, appendObs(observation(2, 45), observation(2, 60)))
	require.Empty(t, queued(), "the observer may not step over the rounds of an unreconstructed gap, and nothing below it was staged yet")

	// A reconstruction that covers through round 45 releases those rounds, and only those: the head at 60 still lies above what is covered.
	_, err = db.StageSuffixReplay(2, 41, 2, 45, replaySet(2, 42, 45))
	require.NoError(t, err)
	require.Equal(t, replaySet(2, 42, 45), queued(), "the reconstructed rounds come first, in commit order")

	// Covering the rest releases the range, and the range is whole: the head the installs carried in is staged by the replay, not by them.
	_, err = db.StageSuffixReplay(2, 45, 2, 60, replaySet(2, 46, 60))
	require.NoError(t, err)
	pending := queued()
	require.Len(t, pending, 19, "every round of the gap, round by round")
	require.EqualValues(t, 42, pending[0].RootRound)
	require.EqualValues(t, 60, pending[len(pending)-1].RootRound)
	for i := 1; i < len(pending); i++ {
		require.EqualValues(t, pending[i-1].RootRound+1, pending[i].RootRound, "the history has no hole")
	}

	// With the gap covered, the next install is queued and consumed exactly as on a store that never jumped: the rounds above the gap's range
	// were executed in order, and the hold does not reach them.
	require.NoError(t, appendObs(observation(2, 61)))
	require.Len(t, queued(), 20, "a store whose owed range is reconstructed keeps observing")
}

// gatedStore is a checkpoint-started store that stood at round 41 of epoch 2 and jumped to round 60 by an install that carried the head's
// observation, the way the recovery path commits a jump (CommitBlockReplay), with commit committing the store's own blocks after it, one
// round at a time, through the same commit path a root that follows consensus uses.
func gatedStore(t *testing.T) (db BoltDB, commit func(round uint64), queued func() []ObservationInput) {
	return gatedStoreFrom(t, false)
}

// gatedStoreFrom is gatedStore whose store, when imported is set, started from an imported boundary at epoch 2's anchor (slot 40), the way a
// checkpoint import installs it before anything else.
func gatedStoreFrom(t *testing.T, imported bool) (db BoltDB, commit func(round uint64), queued func() []ObservationInput) {
	t.Helper()
	db, err := NewBoltStorage(filepath.Join(t.TempDir(), "rootchain.db"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	require.NoError(t, db.MarkCheckpointFollower([32]byte{0x01}))
	if imported {
		a := &rctypes.EpochAnchor{Epoch: 2, Slot: 40, GenesisID: bytes.Repeat([]byte{1}, 32), StateRoot: bytes.Repeat([]byte{4}, 32)}
		root := &ExecutedBlock{BlockData: &rctypes.BlockData{Version: 3, Epoch: 2, Round: 40, Payload: &rctypes.Payload{Version: 3}, Anchor: a}}
		// the import's anchor passes over the empty store's genesis root, which is not this store's history
		require.NoError(t, db.InstallEpochAnchorRoot(root, a, &AnchorOwed{BelowEpoch: 1, Below: 1, Epoch: 1, Sealed: 30}))
		gap, err := db.ReadCheckpointReplayGap()
		require.NoError(t, err)
		require.Nil(t, gap, "a checkpoint store's import owes nothing before its boundary")
	}
	block := func(round uint64) *ExecutedBlock {
		b := mockExecutedBlock(round, round-1)
		b.BlockData.Epoch = 2
		b.CommitQc = b.BlockData.Qc
		return &b
	}
	require.NoError(t, db.WriteBlock(block(41), true))
	require.NoError(t, db.CommitBlockReplay(block(60), 41, []ObservationInput{observation(2, 60)}))
	commit = func(round uint64) {
		t.Helper()
		require.NoError(t, db.CommitBlock(block(round), nil, nil, []ObservationInput{observation(2, round)}))
	}
	queued = func() []ObservationInput {
		t.Helper()
		out, _, err := db.PendingObservations(MaxReplayInputs)
		require.NoError(t, err)
		return out
	}
	return db, commit, queued
}

// requireWholeRun checks the observer's queue is the committed chain from the round after from to to, one round after another.
func requireWholeRun(t *testing.T, pending []ObservationInput, from, to uint64) {
	t.Helper()
	require.NotEmpty(t, pending)
	require.EqualValues(t, from+1, pending[0].RootRound)
	require.EqualValues(t, to, pending[len(pending)-1].RootRound, "the observer reaches the head")
	for i := 1; i < len(pending); i++ {
		require.EqualValues(t, pending[i-1].RootRound+1, pending[i].RootRound, "the history has no hole")
	}
}

// Review round 5 confirmation: a checkpoint-started root that follows consensus keeps committing while the range its jump passed over is
// reconstructed, and nothing installs another head. The rounds it commits are executed in order above the jump's head, so they are queued and
// held behind the gate - not owed - and once the jump's range is staged the observer walks it and then every round committed since, up to
// the head. Owing them instead would extend the gap with every commit, and with no install to name the range the gate would never reopen.
func TestAGatedStoreQueuesTheRoundsItCommitsInOrder(t *testing.T) {
	db, commit, queued := gatedStore(t)
	commit(61)
	require.Empty(t, queued(), "nothing above the gap's start is consumable before the range is reconstructed")

	_, err := db.StageSuffixReplay(2, 41, 2, 60, replaySet(2, 42, 60))
	require.NoError(t, err)
	for round := uint64(62); round <= 200; round++ {
		commit(round)
	}
	gap, err := db.ReadCheckpointReplayGap()
	require.NoError(t, err)
	require.EqualValues(t, 60, gap.Round, "the rounds committed in order above the jump's head are not owed")
	requireWholeRun(t, queued(), 41, 200)
	ackThrough(t, db, 200)
	_, cursor, err := db.PendingObservations(1)
	require.NoError(t, err)
	require.EqualValues(t, 200, cursor.ID.Round, "the observer catches up with the head without another install")
}

// Past the window a gated store queues nothing more (R2-P2): the rounds are owed, the gap is extended over them, and the store keeps the
// observation at the gap's new top - the anchor its worker reconstructs them against, with no install to name them. Once they are staged,
// the observer walks the whole chain to the head, and the rounds queued after the reach moved up follow without a hole.
func TestAGatedStoreOwesTheRoundsPastTheWindowAndKeepsTheirAnchor(t *testing.T) {
	prior := GatedQueueWindow
	GatedQueueWindow = 5
	t.Cleanup(func() { GatedQueueWindow = prior })
	db, commit, queued := gatedStore(t)
	head, err := db.ReadReplayGapHead()
	require.NoError(t, err)
	require.Equal(t, observation(2, 60), *head, "the jump's head is the gap's anchor")

	for round := uint64(61); round <= 70; round++ {
		commit(round)
	}
	gap, err := db.ReadCheckpointReplayGap()
	require.NoError(t, err)
	require.EqualValues(t, 70, gap.Round, "the rounds past the window are owed")
	head, err = db.ReadReplayGapHead()
	require.NoError(t, err)
	require.Equal(t, observation(2, 70), *head, "and the last of them is the anchor they are reconstructed against")
	countQueued := func() int {
		n := 0
		require.NoError(t, db.db.View(func(tx *bbolt.Tx) error {
			c := tx.Bucket(bucketMetadata).Cursor()
			for k, _ := c.Seek(keyObsPrefix); bytes.HasPrefix(k, keyObsPrefix); k, _ = c.Next() {
				n++
			}
			return nil
		}))
		return n
	}
	require.Equal(t, 1, countQueued(), "past the window nothing is queued: only the jump's own head is")

	// The jump's range is staged; the store still owes (60, 70], which is exactly what the worker names from the store alone.
	_, err = db.StageSuffixReplay(2, 41, 2, 60, replaySet(2, 42, 60))
	require.NoError(t, err)
	commit(71) // past the window above the reconstructed round 60: owed too
	gap, err = db.ReadCheckpointReplayGap()
	require.NoError(t, err)
	replay, err := db.SuffixReplay()
	require.NoError(t, err)
	head, err = db.ReadReplayGapHead()
	require.NoError(t, err)
	owed, ok := OwedReplay(replay, gap, gap.BelowEpoch, gap.BelowEpoch, gap.Below, head.RootEpoch, head.RootRound)
	require.True(t, ok)
	require.Equal(t, SuffixRange{BelowEpoch: 2, Below: 60, ToEpoch: 2, To: 71}, owed)
	require.EqualValues(t, 60, queued()[len(queued())-1].RootRound, "the gate holds until the owed rounds are staged")

	_, err = db.StageSuffixReplay(2, 60, 2, 71, replaySet(2, 61, 71))
	require.NoError(t, err)
	for round := uint64(72); round <= 80; round++ {
		commit(round)
	}
	gap, err = db.ReadCheckpointReplayGap()
	require.NoError(t, err)
	require.EqualValues(t, 71, gap.Round, "with the gap covered the store observes as before")
	requireWholeRun(t, queued(), 41, 80)
}

// The same gap record on a store that is not checkpoint-started is not a reason to hold its observer back: such a root has no reconstruction to
// wait for, and it has always observed past the rounds a recovery install jumped over (review #1591b R2-P1).
func TestAnOrdinaryRootIsNotHeldBackByAJump(t *testing.T) {
	db, err := NewBoltStorage(filepath.Join(t.TempDir(), "rootchain.db"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })

	head := mockExecutedBlock(41, 42)
	head.BlockData.Epoch = 2
	head.CommitQc = head.BlockData.Qc
	require.NoError(t, db.WriteBlock(&head, true))
	_, err = db.RecordCheckpointReplayGap(41, 60)
	require.NoError(t, err)
	require.NoError(t, db.db.Update(func(tx *bbolt.Tx) error {
		reach, err := observationReachTx(tx)
		if err != nil {
			return err
		}
		require.False(t, reach.gated, "a genesis-started root keeps observing after a jump")
		return appendObservationsTx(tx.Bucket(bucketMetadata), reach, []ObservationInput{observation(2, 60), observation(2, 61)})
	}))
	pending, _, err := db.PendingObservations(64)
	require.NoError(t, err)
	require.Equal(t, []ObservationInput{observation(2, 60), observation(2, 61)}, pending)
}

// A gap keeps the epoch it started in, once, and the record read back from disk names it: it is the only way a later install can name the
// first round it owes.
func TestTheRecordedGapKeepsTheEpochItStartedIn(t *testing.T) {
	db, err := NewBoltStorage(filepath.Join(t.TempDir(), "rootchain.db"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })

	head := mockExecutedBlock(41, 42)
	head.BlockData.Epoch = 2
	head.CommitQc = head.BlockData.Qc
	require.NoError(t, db.WriteBlock(&head, true))
	gap, err := db.RecordCheckpointReplayGap(41, 200)
	require.NoError(t, err)
	require.Equal(t, uint64(2), gap.BelowEpoch, "the epoch of the round the store stood at, read before the install pruned it")

	// A second jump keeps the epoch the gap started in, however far the epoch of the install that records it has moved.
	gap, err = db.RecordCheckpointReplayGap(200, 300)
	require.NoError(t, err)
	require.Equal(t, uint64(2), gap.BelowEpoch)

	// A record written before the gap named its epoch decodes into the same four fields, with the epoch left unrecorded.
	raw, err := basetypes.Cbor.Marshal([]uint64{41, 200, 1, 41})
	require.NoError(t, err)
	decoded, err := decodeReplayGap(raw)
	require.NoError(t, err)
	require.Equal(t, &CheckpointReplayGap{Below: 41, Round: 200, Gaps: 1, Last: 41}, decoded)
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
	require.Equal(t, &SuffixBackfillStatus{From: 41, To: 44, Replayed: 44, Consumed: 42, State: "replayed", CursorEpoch: 3, CursorRound: 42}, store.SuffixBackfill())
	require.False(t, store.SuffixBackfill().Complete())
	require.EqualValues(t, 43, store.SuffixBackfill().Next())

	ackThrough(t, db, 44)
	require.Equal(t, &SuffixBackfillStatus{From: 41, To: 44, Replayed: 44, Consumed: 44, State: "complete", CursorEpoch: 3, CursorRound: 44}, store.SuffixBackfill())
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

// epochGapStore is suffixStore with the gap's epoch recorded, as a follower records it from the head it stood at: the observer's reach is
// then gated on the reconstructed run (observationReachTx).
func epochGapStore(t *testing.T, belowEpoch, below, round uint64) (BoltDB, *BlockStore) {
	t.Helper()
	db, store := suffixStore(t, 0, 0)
	require.NoError(t, db.db.Update(func(tx *bbolt.Tx) error { return mergeReplayGapTx(tx, belowEpoch, below, round) }))
	return db, store
}

// A run that crosses an epoch switch continues from a position of the old epoch: its sealed snapshot S_e (here round 50; epoch 3 is anchored
// at 53, so its first block is the child of 53 and 51..53 is epoch 2's tail). The store records it only when the observer has accounted for
// that position - consumed it, or holds it queued - so the observer never enters the new epoch without having seen the end of the old one.
// The tail is reported as frozen once the observer has consumed S_e; until then it is inside the gap, which keeps the duty backfilling.
func TestSuffixReplayCrossesAnEpochOnlyFromAnAccountedPosition(t *testing.T) {
	db, store := epochGapStore(t, 2, 40, 70)
	crossing := replaySet(3, 54, 70)

	_, err := db.StageSuffixReplay(2, 50, 3, 70, crossing)
	require.ErrorIs(t, err, ErrSuffixReplay, "S_e is neither consumed nor queued: the crossing is refused")
	replay, err := store.SuffixReplay()
	require.NoError(t, err)
	require.Nil(t, replay, "nothing of the refused run is recorded")

	_, err = db.StageSuffixReplay(2, 40, 2, 50, replaySet(2, 41, 50))
	require.NoError(t, err)
	_, err = db.StageSuffixReplay(2, 50, 3, 70, crossing)
	require.NoError(t, err, "S_e is queued: the observer consumes it before anything of epoch 3")
	replay, err = store.SuffixReplay()
	require.NoError(t, err)
	require.Equal(t, []uint64{2, 40, 3, 70}, []uint64{replay.BelowEpoch, replay.Below, replay.ToEpoch, replay.To}, "one run across the switch")
	tail := UnverifiedReplay{FromEpoch: 2, FromRound: 51, ToEpoch: 2, ToRound: 53}
	require.Equal(t, []UnverifiedReplay{tail}, replay.Tails)

	pending, _, err := db.PendingObservations(64)
	require.NoError(t, err)
	require.Len(t, pending, 10+17, "epoch 2's part and epoch 3's, and nothing of the tail")
	status, err := store.ReplayStatus(64)
	require.NoError(t, err)
	require.Empty(t, status.FrozenTails, "S_e is not consumed yet: the tail is not frozen")
	require.False(t, store.SuffixBackfill().Complete())

	ackThrough(t, db, 50)
	status, err = store.ReplayStatus(64)
	require.NoError(t, err)
	require.Equal(t, []UnverifiedReplay{tail}, status.FrozenTails, "S_e consumed: the tail after it is frozen")
	require.False(t, store.SuffixBackfill().Complete(), "epoch 3's part is still owed")
	ackThrough(t, db, 70)
	require.True(t, store.SuffixBackfill().Complete())

	_, err = db.StageSuffixReplay(2, 50, 3, 70, crossing)
	require.NoError(t, err, "restaging a recorded crossing is idempotent")

	// a set whose first block is not past the position it claims to continue from, or that skips an epoch, is not a crossing
	_, err = db.StageSuffixReplay(2, 60, 3, 70, crossing)
	require.ErrorIs(t, err, ErrSuffixReplay)
	_, err = db.StageSuffixReplay(1, 50, 3, 70, crossing)
	require.ErrorIs(t, err, ErrSuffixReplay)
}

// The live run's case: the reconstruction covered the first jump, so the observer was not held back and consumed the rounds the follower then
// executed one at a time - across the switch, S_e and epoch 2's tail included, into epoch 3. A second jump in epoch 3 reopens the range above
// what the record covers. The run that crosses from S_e is then at a position the cursor has passed in a later epoch: consumed, in order. It is
// accounted for, and the reconstruction continues into epoch 3 instead of being refused for good.
func TestSuffixReplayCrossesFromAPositionTheCursorPassedIntoTheNextEpoch(t *testing.T) {
	db, store := epochGapStore(t, 2, 40, 45)
	require.NoError(t, db.MarkCheckpointFollower([32]byte{1}))
	_, err := db.StageSuffixReplay(2, 40, 2, 45, replaySet(2, 41, 45))
	require.NoError(t, err)
	// the first jump is covered: the follower executes 46..60 one at a time, across the switch (S_2 at 50, epoch 3 anchored at 53)
	_, err = db.StageObservations(append(replaySet(2, 46, 53), replaySet(3, 54, 60)...))
	require.NoError(t, err)
	ackThrough(t, db, 60)
	cur, err := store.ObservationCursor()
	require.NoError(t, err)
	require.Equal(t, [2]uint64{3, 60}, [2]uint64{cur.ID.Epoch, cur.ID.Round}, "the observer consumed into epoch 3")

	// the second jump, in epoch 3
	_, err = db.RecordCheckpointReplayGap(60, 70)
	require.NoError(t, err)
	status := store.SuffixBackfill()
	require.Equal(t, &SuffixBackfillStatus{FromEpoch: 2, From: 41, ToEpoch: 2, To: 70, ReplayedEpoch: 2, Replayed: 45, ConsumedEpoch: 2, Consumed: 45, State: "replayed",
		CursorEpoch: 3, CursorRound: 60}, status)

	_, err = db.StageSuffixReplay(2, 45, 2, 50, replaySet(2, 46, 50))
	require.NoError(t, err, "epoch 2's part up to S_2: every position of it is at or below the cursor")
	require.Equal(t, &SuffixBackfillStatus{FromEpoch: 2, From: 41, ToEpoch: 2, To: 70, ReplayedEpoch: 2, Replayed: 50, ConsumedEpoch: 2, Consumed: 50,
		State: "replayed", CursorEpoch: 3, CursorRound: 60}, store.SuffixBackfill(),
		"the live run's status: replayed and consumed through S_2, the rest owed; the cursor says where the observer really stands")
	_, err = db.StageSuffixReplay(2, 50, 3, 70, replaySet(3, 54, 70))
	require.NoError(t, err, "S_2 was consumed on the way into epoch 3: the crossing is accounted for")
	replay, err := store.SuffixReplay()
	require.NoError(t, err)
	require.Equal(t, []uint64{2, 40, 3, 70}, []uint64{replay.BelowEpoch, replay.Below, replay.ToEpoch, replay.To})
	require.Equal(t, []UnverifiedReplay{{FromEpoch: 2, FromRound: 51, ToEpoch: 2, ToRound: 53}}, replay.Tails)
	ackThrough(t, db, 70)
	require.True(t, store.SuffixBackfill().Complete(), "the rounds the second jump passed over are consumed: the gap is closed")
}

// A cursor in a later epoch vouches for a position only where the observer is held back over the rounds jumps passed over: a store started
// from a checkpoint whose gap names its epoch. A store that is not held back (an ordinary root, or a gap recorded before it named its epoch)
// may have stepped over rounds it never saw, and there only the cursor's own epoch counts. (The held-back case that is accepted is
// TestSuffixReplayCrossesFromAPositionTheCursorPassedIntoTheNextEpoch.)
func TestSuffixReplayTrustsALaterEpochCursorOnlyWhereTheObserverIsHeldBack(t *testing.T) {
	stage := func(t *testing.T, db BoltDB) error {
		t.Helper()
		_, err := db.StageObservations(append(replaySet(2, 41, 53), replaySet(3, 54, 60)...))
		require.NoError(t, err)
		ackThrough(t, db, 60)
		_, err = db.StageSuffixReplay(2, 50, 3, 70, replaySet(3, 54, 70))
		return err
	}
	t.Run("an ordinary root", func(t *testing.T) {
		db, _ := epochGapStore(t, 2, 40, 70)
		require.ErrorIs(t, stage(t, db), ErrSuffixReplay)
	})
	t.Run("a gap that names no epoch", func(t *testing.T) {
		db, _ := suffixStore(t, 0, 0)
		require.NoError(t, db.MarkCheckpointFollower([32]byte{1}))
		require.NoError(t, db.db.Update(func(tx *bbolt.Tx) error { return mergeReplayGapTx(tx, 0, 40, 70) }))
		gap, err := db.ReadCheckpointReplayGap()
		require.NoError(t, err)
		require.Zero(t, gap.BelowEpoch)
		require.ErrorIs(t, stage(t, db), ErrSuffixReplay)
	})
	t.Run("held back only with a gap that names its epoch", func(t *testing.T) {
		held := func(db BoltDB) bool {
			var h bool
			require.NoError(t, db.db.View(func(tx *bbolt.Tx) (err error) { h, err = observerHeldBackTx(tx.Bucket(bucketMetadata)); return err }))
			return h
		}
		db, _ := suffixStore(t, 0, 0)
		require.False(t, held(db), "an ordinary root")
		require.NoError(t, db.MarkCheckpointFollower([32]byte{1}))
		require.False(t, held(db), "a checkpoint store that never jumped stages nothing, and nothing is assumed of it")
		require.NoError(t, db.db.Update(func(tx *bbolt.Tx) error { return mergeReplayGapTx(tx, 2, 40, 70) }))
		require.True(t, held(db), "a checkpoint store whose gap names its epoch")
	})
}

// A range that starts at or past S_e crosses from its own start: the position the follower stood at. It is accounted for only when the
// observer has consumed it (or holds it queued); a cursor in an earlier position is not enough.
func TestSuffixReplayCrossesFromTheRangeStartOnlyWhenConsumed(t *testing.T) {
	db, store := epochGapStore(t, 2, 52, 70)
	crossing := replaySet(3, 54, 70)
	_, err := db.StageSuffixReplay(2, 52, 3, 70, crossing)
	require.ErrorIs(t, err, ErrSuffixReplay, "the observer has not seen round 52")

	_, err = db.StageObservations([]ObservationInput{observation(2, 51), observation(2, 52)})
	require.NoError(t, err)
	ackThrough(t, db, 51)
	_, err = db.StageSuffixReplay(2, 52, 3, 70, crossing)
	require.NoError(t, err, "round 52 is queued: it is consumed before epoch 3")
	replay, err := store.SuffixReplay()
	require.NoError(t, err)
	require.Equal(t, []UnverifiedReplay{{FromEpoch: 2, FromRound: 53, ToEpoch: 2, ToRound: 53}}, replay.Tails)
	ackThrough(t, db, 70)
	require.True(t, store.SuffixBackfill().Complete())
	status, err := store.ReplayStatus(64)
	require.NoError(t, err)
	require.Len(t, status.FrozenTails, 1)
}

// A run that does not continue the covered range is kept apart, as the pending run: it is staged but not reachable, and the gap stays
// reported as not reconstructed above the covered range until the chunk below joins the two. Then the record is one run again.
func TestSuffixReplayKeepsARunItDoesNotContinuePending(t *testing.T) {
	db, store := suffixStore(t, 40, 44)
	_, err := db.StageSuffixReplay(3, 40, 3, 44, replaySet(3, 41, 44))
	require.NoError(t, err)
	ackThrough(t, db, 44)
	require.True(t, store.SuffixBackfill().Complete())

	// A deeper jump is reconstructed from its head down: the top chunk (60,61] does not meet the covered range.
	_, err = db.RecordCheckpointReplayGap(44, 61)
	require.NoError(t, err)
	_, err = db.StageSuffixReplay(3, 60, 3, 61, replaySet(3, 61, 61))
	require.NoError(t, err)
	status := store.SuffixBackfill()
	require.Equal(t, "replayed", status.State)
	require.EqualValues(t, 44, status.Replayed, "the joined run still ends at 44: the pending run is not reachable")
	require.EqualValues(t, 41, status.From)
	require.EqualValues(t, 61, status.To)
	replay, err := store.SuffixReplay()
	require.NoError(t, err)
	require.Equal(t, &SuffixSegment{BelowEpoch: 3, Below: 60, ToEpoch: 3, To: 61}, replay.Pending)
	require.Equal(t, []uint64{3, 40, 3, 44}, []uint64{replay.BelowEpoch, replay.Below, replay.ToEpoch, replay.To},
		"the reach (observationReachTx) reads the joined run only")

	// The chunk below it ends exactly where the pending run starts: the record joins into one run, and the observer reaches the head.
	_, err = db.StageSuffixReplay(3, 44, 3, 60, replaySet(3, 45, 60))
	require.NoError(t, err)
	replay, err = store.SuffixReplay()
	require.NoError(t, err)
	require.Equal(t, []uint64{3, 40, 3, 61}, []uint64{replay.BelowEpoch, replay.Below, replay.ToEpoch, replay.To})
	require.Nil(t, replay.Pending)
	require.EqualValues(t, 61, store.SuffixBackfill().Replayed)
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

// An epoch anchor install puts the successor's anchor in place of the rounds between this root's position and the old epoch's sealed
// snapshot, which it never executed and which nothing queues. Those rounds are owed in the install's own transaction, like a recovery jump's,
// with the snapshot's observation as the gap's head: otherwise the observer would go from the store's last round straight into the new epoch
// and the duty would call a run with a hole in it reconstructed (the -race stress run of ccb0d5289). The tail after the snapshot is not owed.
func TestAnAnchorInstallOwesTheRoundsItPassesOver(t *testing.T) {
	anchorAt := func(slot uint64) (*ExecutedBlock, *rctypes.EpochAnchor) {
		a := &rctypes.EpochAnchor{Epoch: 3, Slot: slot, GenesisID: bytes.Repeat([]byte{2}, 32), StateRoot: bytes.Repeat([]byte{3}, 32)}
		return &ExecutedBlock{BlockData: &rctypes.BlockData{Version: 3, Epoch: 3, Round: slot, Payload: &rctypes.Payload{Version: 3}, Anchor: a}}, a
	}
	sealed := observation(2, 160)
	t.Run("a store below the sealed snapshot owes up to it", func(t *testing.T) {
		db, _, _ := gatedStoreFrom(t, true) // imported at epoch 2's anchor, then a jump from 41 to 60
		root, a := anchorAt(169)
		require.NoError(t, db.InstallEpochAnchorRoot(root, a, &AnchorOwed{BelowEpoch: 2, Below: 60, Epoch: 2, Sealed: 160, Head: &sealed}))
		gap, err := db.ReadCheckpointReplayGap()
		require.NoError(t, err)
		require.Equal(t, uint64(41), gap.Below, "the gap still starts where the first jump left the store")
		require.EqualValues(t, 2, gap.RoundEpoch)
		require.EqualValues(t, 160, gap.Round, "and now ends at the sealed snapshot, not in the tail or at the anchor")
		head, err := db.ReadReplayGapHead()
		require.NoError(t, err)
		require.Equal(t, sealed, *head, "the snapshot's observation is what the owed rounds are judged against")

		// a reconstruction to the head of the last jump no longer opens the gate: the rounds up to the snapshot are still owed
		_, err = db.StageSuffixReplay(2, 41, 2, 60, replaySet(2, 42, 60))
		require.NoError(t, err)
		replay, err := db.SuffixReplay()
		require.NoError(t, err)
		owed, ok := OwedReplay(replay, gap, gap.BelowEpoch, gap.BelowEpoch, gap.Below, head.RootEpoch, head.RootRound)
		require.True(t, ok)
		require.Equal(t, SuffixRange{BelowEpoch: 2, Below: 60, ToEpoch: 2, To: 160}, owed)
	})
	t.Run("the round right above the store's is owed too", func(t *testing.T) {
		db, _, _ := gatedStoreFrom(t, true)
		root, a := anchorAt(169)
		next := observation(2, 61)
		require.NoError(t, db.InstallEpochAnchorRoot(root, a, &AnchorOwed{BelowEpoch: 2, Below: 60, Epoch: 2, Sealed: 61, Head: &next}))
		gap, err := db.ReadCheckpointReplayGap()
		require.NoError(t, err)
		require.EqualValues(t, 61, gap.Round, "the anchor install queues no observation of the snapshot")
	})
	t.Run("a one-position gap closes once its snapshot is replayed and consumed", func(t *testing.T) {
		// a follower that never jumped installs epoch 3's anchor at 66 while it stands at (2,69), one round below epoch 2's sealed end (2,70)
		db, err := NewBoltStorage(filepath.Join(t.TempDir(), "rootchain.db"))
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, db.Close()) })
		require.NoError(t, db.MarkCheckpointFollower([32]byte{0x01}))
		store := &BlockStore{storage: db, log: slog.New(slog.DiscardHandler)}
		root, a := anchorAt(66)
		seal := observation(2, 70)
		require.NoError(t, db.InstallEpochAnchorRoot(root, a, &AnchorOwed{BelowEpoch: 2, Below: 69, Epoch: 2, Sealed: 70, Head: &seal}))
		status := store.SuffixBackfill()
		require.NotNil(t, status, "the one owed position is reported")
		require.Equal(t, []uint64{2, 70, 2, 70}, []uint64{status.FromEpoch, status.From, status.ToEpoch, status.To})
		require.False(t, status.Complete())

		_, err = db.StageSuffixReplay(2, 69, 2, 70, replaySet(2, 70, 70))
		require.NoError(t, err)
		ackThrough(t, db, 70)
		cur, err := store.ObservationCursor()
		require.NoError(t, err)
		require.Equal(t, []uint64{2, 70}, []uint64{cur.ID.Epoch, cur.ID.Round})
		status = store.SuffixBackfill()
		require.NotNil(t, status)
		require.True(t, status.Complete(), "the snapshot was replayed and consumed: %+v", status)
		vr, err := rootregistry.RootState{Backoff: vrBackoffOf(), Acknowledged: [32]byte{0x01}}.Encode()
		require.NoError(t, err)
		duty := VRDuty(vr, &VRObservation{Gap: store.CheckpointReplayGap(), Backfill: status})
		require.NotContains(t, duty.Detail, "reached over unexecuted blocks", "the gap no longer keeps the duty backfilling")
	})
	t.Run("a root that never jumped records the gap from its own position", func(t *testing.T) {
		db, err := NewBoltStorage(filepath.Join(t.TempDir(), "rootchain.db"))
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, db.Close()) })
		root, a := anchorAt(169)
		require.NoError(t, db.InstallEpochAnchorRoot(root, a, &AnchorOwed{BelowEpoch: 2, Below: 137, Epoch: 2, Sealed: 160, Head: &sealed}))
		gap, err := db.ReadCheckpointReplayGap()
		require.NoError(t, err)
		require.Equal(t, CheckpointReplayGap{Below: 137, Round: 160, Gaps: 1, Last: 137, BelowEpoch: 2, RoundEpoch: 2, LastEpoch: 2}, *gap)
	})
	t.Run("nothing is owed by an install without a passed-over range", func(t *testing.T) {
		db, err := NewBoltStorage(filepath.Join(t.TempDir(), "rootchain.db"))
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, db.Close()) })
		root, a := anchorAt(169)
		require.NoError(t, db.InstallEpochAnchorRoot(root, a, nil))
		gap, err := db.ReadCheckpointReplayGap()
		require.NoError(t, err)
		require.Nil(t, gap)
	})
}

// A checkpoint import activates epochs 2..N in order on its fresh store, and every anchor after the first passes over an epoch the store never
// executed. That history is the archive's authenticated replay, not rounds this store owes: while the import's mark stands, anchors up to its
// boundary owe nothing. The mark is the follower mark's own write, and only the import's last write removes it: an anchor past the boundary,
// or any anchor once the import has finished, owes what it passes over, and a store whose import never finished says so after a restart.
func TestACheckpointImportsActivationsOweNothingUpToItsBoundary(t *testing.T) {
	anchorAt := func(epoch, slot uint64) (*ExecutedBlock, *rctypes.EpochAnchor) {
		a := &rctypes.EpochAnchor{Epoch: epoch, Slot: slot, GenesisID: bytes.Repeat([]byte{byte(epoch)}, 32), StateRoot: bytes.Repeat([]byte{3}, 32)}
		return &ExecutedBlock{BlockData: &rctypes.BlockData{Version: 3, Epoch: epoch, Round: slot, Payload: &rctypes.Payload{Version: 3}, Anchor: a}}, a
	}
	install := func(t *testing.T, db BoltDB, epoch, slot uint64, owed *AnchorOwed) {
		t.Helper()
		root, a := anchorAt(epoch, slot)
		require.NoError(t, db.InstallEpochAnchorRoot(root, a, owed))
	}
	gapOf := func(t *testing.T, db BoltDB) *CheckpointReplayGap {
		t.Helper()
		gap, err := db.ReadCheckpointReplayGap()
		require.NoError(t, err)
		return gap
	}
	// the import's sequence: epoch 2's anchor over the genesis root, then each later epoch's over the anchor before it, below its sealed end
	importThrough := func(t *testing.T, path string, through uint64) BoltDB {
		t.Helper()
		db, err := NewBoltStorage(path)
		require.NoError(t, err)
		require.NoError(t, db.MarkCheckpointImport([32]byte{0x01}, through))
		install(t, db, 2, 40, &AnchorOwed{BelowEpoch: 1, Below: 1, Epoch: 1, Sealed: 30})
		slot := uint64(40)
		for e := uint64(3); e <= through; e++ {
			install(t, db, e, 100*e+40, &AnchorOwed{BelowEpoch: e - 1, Below: slot, Epoch: e - 1, Sealed: 100*e + 20})
			slot = 100*e + 40
		}
		return db
	}

	t.Run("an import at epoch 5 owes nothing for epochs 2..4", func(t *testing.T) {
		db := importThrough(t, filepath.Join(t.TempDir(), "rootchain.db"), 5)
		t.Cleanup(func() { require.NoError(t, db.Close()) })
		require.Nil(t, gapOf(t, db), "the archive supplies the history the activations passed over")
		require.NoError(t, db.FinishCheckpointImport())
		_, pending, err := db.CheckpointImportPending()
		require.NoError(t, err)
		require.False(t, pending)

		// the follower then installs epoch 6's anchor live, below epoch 5's sealed end: that owes, as any live install does
		head := observation(5, 620)
		install(t, db, 6, 640, &AnchorOwed{BelowEpoch: 5, Below: 590, Epoch: 5, Sealed: 620, Head: &head})
		require.Equal(t, CheckpointReplayGap{Below: 590, Round: 620, Gaps: 1, Last: 590, BelowEpoch: 5, RoundEpoch: 5, LastEpoch: 5}, *gapOf(t, db))
	})
	t.Run("an anchor past the boundary owes even while the import is unfinished", func(t *testing.T) {
		db := importThrough(t, filepath.Join(t.TempDir(), "rootchain.db"), 3)
		t.Cleanup(func() { require.NoError(t, db.Close()) })
		require.Nil(t, gapOf(t, db))
		install(t, db, 4, 440, &AnchorOwed{BelowEpoch: 3, Below: 340, Epoch: 3, Sealed: 420})
		require.Equal(t, CheckpointReplayGap{Below: 340, Round: 420, Gaps: 1, Last: 340, BelowEpoch: 3, RoundEpoch: 3, LastEpoch: 3}, *gapOf(t, db))
	})
	t.Run("a crash between import steps leaves the store marked unfinished", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "rootchain.db")
		db := importThrough(t, path, 3) // epochs 2 and 3 of an import through 5: the crash comes before epoch 4's activation
		require.NoError(t, db.Close())
		db, err := NewBoltStorage(path)
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, db.Close()) })
		through, pending, err := db.CheckpointImportPending()
		require.NoError(t, err)
		require.True(t, pending, "a restart still sees the import as unfinished, so nothing runs it")
		require.EqualValues(t, 3, through)
		// a retry of the same import resumes on it; another boundary, or a plain follower mark, does not
		require.NoError(t, db.MarkCheckpointImport([32]byte{0x01}, 3))
		require.Error(t, db.MarkCheckpointImport([32]byte{0x01}, 5))
		require.NoError(t, db.FinishCheckpointImport())
		require.Error(t, db.MarkCheckpointImport([32]byte{0x01}, 3), "a finished import cannot be reopened to exempt more anchors")
	})
	t.Run("a store marked a follower without an import owes from epoch 3 on", func(t *testing.T) {
		db, err := NewBoltStorage(filepath.Join(t.TempDir(), "rootchain.db"))
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, db.Close()) })
		require.NoError(t, db.MarkCheckpointFollower([32]byte{0x01}))
		require.Error(t, db.MarkCheckpointImport([32]byte{0x01}, 3), "the import mark is written with the follower mark or not at all")
		install(t, db, 2, 40, &AnchorOwed{BelowEpoch: 1, Below: 1, Epoch: 1, Sealed: 30})
		require.Nil(t, gapOf(t, db), "its first anchor is its boundary")
		install(t, db, 3, 340, &AnchorOwed{BelowEpoch: 2, Below: 40, Epoch: 2, Sealed: 320})
		require.NotNil(t, gapOf(t, db))
	})
}

// When faulty leaders stretch an old epoch's empty suffix, its sealed end can lie at or past the next epoch's anchor round: here epoch 2 seals
// at round 70 and epoch 3 is anchored at 66. A later jump in epoch 3 then installs a head (3,69) whose round is below the gap's top (2,70) and
// whose position is above it. The gap record, the backfill status and the duty compare positions, so the jump extends the owed range and an
// observer that consumed epoch 2 through round 70 has not consumed (3,69).
func TestTheGapComparesOverlappedEpochsByPosition(t *testing.T) {
	db, store := epochGapStore(t, 2, 40, 70)
	require.NoError(t, db.MarkCheckpointFollower([32]byte{1}))
	gap := store.CheckpointReplayGap()
	require.Equal(t, CheckpointReplayGap{Below: 40, Round: 70, Gaps: 1, Last: 40, BelowEpoch: 2, LastEpoch: 2}, *gap)

	merged := MergeCheckpointReplayGap(gap, 3, 67, 3, 69)
	require.Equal(t, CheckpointReplayGap{Below: 40, Round: 69, Gaps: 2, Last: 67, BelowEpoch: 2, RoundEpoch: 3, LastEpoch: 3}, *merged,
		"(3,69) is above (2,70): the range grows into epoch 3")
	require.Same(t, merged, MergeCheckpointReplayGap(merged, 3, 67, 3, 69), "the same install again counts once")
	again := MergeCheckpointReplayGap(merged, 2, 67, 2, 69)
	require.Equal(t, uint64(3), again.Gaps, "an install standing at epoch 2's round 67 is not the one that stood at (3,67)")
	require.Equal(t, []uint64{3, 69}, []uint64{again.RoundEpoch, again.Round}, "(2,69) is below the top (3,69)")

	encoded, err := basetypes.Cbor.Marshal(merged)
	require.NoError(t, err)
	require.NoError(t, db.db.Update(func(tx *bbolt.Tx) error { return tx.Bucket(bucketSafety).Put(replayPositionKey, encoded) }))
	decoded := store.CheckpointReplayGap()
	require.Equal(t, *merged, *decoded, "the record keeps the epoch of the last install")

	_, err = db.StageSuffixReplay(2, 40, 2, 70, replaySet(2, 41, 70))
	require.NoError(t, err)
	ackThrough(t, db, 70)
	status := store.SuffixBackfill()
	require.Equal(t, &SuffixBackfillStatus{FromEpoch: 2, From: 41, ToEpoch: 3, To: 69, ReplayedEpoch: 2, Replayed: 70, ConsumedEpoch: 2, Consumed: 70,
		State: "replayed", CursorEpoch: 2, CursorRound: 70}, status)
	require.False(t, status.Complete(), "round 70 of epoch 2 is not past (3,69)")

	vr, err := rootregistry.RootState{Backoff: vrBackoffOf(), Acknowledged: [32]byte{0x01}}.Encode()
	require.NoError(t, err)
	duty := VRDuty(vr, &VRObservation{Gap: decoded, Backfill: status})
	require.Equal(t, DutyBackfilling, duty.State)
	require.Equal(t, &DutyRange{FromEpoch: 2, From: 71, ToEpoch: 3, To: 69}, duty.Missing)
	require.Contains(t, duty.Detail, "the rounds after (2,40) through (3,69) were reached over unexecuted blocks")
	require.Contains(t, duty.Detail, "covers them through (2,70)")
}
