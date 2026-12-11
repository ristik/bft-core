package storage

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"go.etcd.io/bbolt"
)

// obsAt is a certified observation of one root position: the block and the state root it certified.
func obsAt(epoch, round uint64) ObservationInput {
	block := [32]byte{byte(epoch), byte(round), 1}
	state := [32]byte{byte(epoch), byte(round), 2}
	return ObservationInput{RootEpoch: epoch, RootRound: round, ParentRound: round - 1, RootUCTime: 1000 + round,
		BlockHash: block, StateRoot: state, ShardRound: round + 3}
}

func queueObservations(t *testing.T, db BoltDB, in []ObservationInput) {
	t.Helper()
	require.NoError(t, db.db.Update(func(tx *bbolt.Tx) error {
		return appendObservationsTx(tx.Bucket(bucketMetadata), obsReach{}, in)
	}))
}

func openQueue(t *testing.T) (BoltDB, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "root.db")
	db, err := NewBoltStorage(path, WithNoSync())
	require.NoError(t, err)
	return db, path
}

// An acknowledged observation leaves the queue but not the store: the export of a boundary further along the chain needs the observations
// the observer already consumed, and the history is the only place they are.
func TestAnAcknowledgedObservationIsRetainedForExport(t *testing.T) {
	db, _ := openQueue(t)
	defer db.Close()
	first, second := obsAt(1, 10), obsAt(1, 11)
	queueObservations(t, db, []ObservationInput{first, second})
	require.NoError(t, db.AckObservation(first.ID(), [32]byte{}))

	pending, _, err := db.PendingObservations(8)
	require.NoError(t, err)
	require.Equal(t, []ObservationInput{second}, pending, "the queue holds what is still owed")

	exported, err := db.ObservationHistory(1, 1, 1, 11, 16)
	require.NoError(t, err)
	require.Equal(t, []ObservationInput{first, second}, exported, "the export holds what was committed, acknowledged or not")
}

// The window is bounded: past the limit the oldest entries are evicted, and the count kept beside them stays in step.
func TestTheObservationHistoryEvictsTheOldestBeyondItsWindow(t *testing.T) {
	limit := observationHistoryLimit
	observationHistoryLimit = uint64(4)
	defer func() { observationHistoryLimit = limit }()

	db, _ := openQueue(t)
	defer db.Close()
	var all []ObservationInput
	for round := uint64(1); round <= 6; round++ {
		all = append(all, obsAt(1, round))
	}
	queueObservations(t, db, all)
	for _, o := range all {
		require.NoError(t, db.AckObservation(o.ID(), [32]byte{}))
	}

	exported, err := db.ObservationHistory(1, 1, 1, 6, 16)
	require.NoError(t, err)
	require.Equal(t, all[2:], exported, "the four most recent observations are retained, the two oldest evicted")

	observed := 0
	require.NoError(t, db.db.View(func(tx *bbolt.Tx) error {
		meta := tx.Bucket(bucketMetadata)
		c := meta.Cursor()
		for k, _ := c.Seek(keyObsHistoryPrefix); k != nil; k, _ = c.Next() {
			if !hasPrefix(k, keyObsHistoryPrefix) {
				break
			}
			observed++
		}
		require.Equal(t, uint64(4), decodeCount(t, meta))
		return nil
	}))
	require.Equal(t, 4, observed)
}

func hasPrefix(k, prefix []byte) bool {
	if len(k) < len(prefix) {
		return false
	}
	for i := range prefix {
		if k[i] != prefix[i] {
			return false
		}
	}
	return true
}

func decodeCount(t *testing.T, meta *bbolt.Bucket) uint64 {
	t.Helper()
	raw := meta.Get(keyObsHistoryCount)
	require.Len(t, raw, 8)
	var n uint64
	for _, b := range raw {
		n = n<<8 | uint64(b)
	}
	return n
}

// The export is a position range, oldest first, over the history and the queue together: a range stops where the operator asked, and the
// rounds outside it are not exported even though they are retained.
func TestObservationHistoryExportsARangeInCommitOrder(t *testing.T) {
	db, _ := openQueue(t)
	defer db.Close()
	inputs := []ObservationInput{obsAt(1, 8), obsAt(1, 9), obsAt(2, 1), obsAt(2, 2), obsAt(2, 3)}
	queueObservations(t, db, inputs)
	require.NoError(t, db.AckObservation(inputs[0].ID(), [32]byte{}))
	require.NoError(t, db.AckObservation(inputs[1].ID(), [32]byte{}))

	exported, err := db.ObservationHistory(1, 9, 2, 2, 16)
	require.NoError(t, err)
	require.Equal(t, inputs[1:4], exported, "the range's own positions, in commit order, acknowledged or pending")

	exported, err = db.ObservationHistory(0, 0, 2, 3, 16)
	require.NoError(t, err)
	require.Equal(t, inputs, exported, "a zero epoch leaves that side unbounded")

	exported, err = db.ObservationHistory(2, 3, 2, 3, 16)
	require.NoError(t, err)
	require.Equal(t, inputs[4:], exported)

	exported, err = db.ObservationHistory(1, 1, 1, 7, 16)
	require.NoError(t, err)
	require.Empty(t, exported, "a range with nothing in it is empty, not an error")
}

// The export is an import: a set exported from the root that observed it stages into a fresh store's queue unchanged, which is the whole
// point of carrying it in the archive.
func TestAnExportedHistoryStagesIntoAFreshRoot(t *testing.T) {
	source, _ := openQueue(t)
	defer source.Close()
	var inputs []ObservationInput
	for round := uint64(400); round <= 402; round++ {
		inputs = append(inputs, obsAt(2, round))
	}
	queueObservations(t, source, inputs)
	for _, o := range inputs {
		require.NoError(t, source.AckObservation(o.ID(), [32]byte{}))
	}
	exported, err := source.ObservationHistory(2, 400, 2, 402, MaxReplayInputs)
	require.NoError(t, err)

	set := ReplayInputs{Epoch: 2, Round: 402, Inputs: exported}
	raw, err := set.Encode()
	require.NoError(t, err)
	decoded, err := DecodeReplayInputs(raw)
	require.NoError(t, err)

	fresh, _ := openQueue(t)
	defer fresh.Close()
	added, err := fresh.StageObservations(decoded.Inputs)
	require.NoError(t, err)
	require.Equal(t, len(inputs), added, "the importer's queue takes the exported set whole")
	queued, _, err := fresh.PendingObservations(8)
	require.NoError(t, err)
	require.Equal(t, inputs, queued)
}

// An export is bounded and checked: an unbounded read, or a range with more entries than one read may return, is refused rather than
// answered with a prefix of itself.
func TestObservationHistoryRefusesAnUnboundedRead(t *testing.T) {
	db, _ := openQueue(t)
	defer db.Close()
	queueObservations(t, db, []ObservationInput{obsAt(1, 1), obsAt(1, 2), obsAt(1, 3)})

	_, err := db.ObservationHistory(1, 1, 1, 3, 0)
	require.ErrorIs(t, err, ErrObservationHistory)
	_, err = db.ObservationHistory(1, 1, 1, 3, 2)
	require.ErrorIs(t, err, ErrObservationHistory)
	exported, err := db.ObservationHistory(1, 1, 1, 3, 3)
	require.NoError(t, err)
	require.Len(t, exported, 3)
}

// A store that keeps no observation queue cannot export a history, and says so instead of returning an empty set.
func TestAStoreWithoutAQueueCannotExport(t *testing.T) {
	_, err := (&BlockStore{storage: &memoryStore{}}).ObservationHistory(1, 1, 1, 2, 8)
	require.ErrorIs(t, err, ErrObservationHistory)
}
