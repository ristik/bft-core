package rootevidence_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/keyvaluedb/boltdb"
	. "github.com/unicitynetwork/bft-core/core/rootevidence"
	evidencefixture "github.com/unicitynetwork/bft-core/internal/testutils/evidence"
)

func rollingFixture(t *testing.T, budget uint64) (*Journal, *evidencefixture.Fixture) {
	t.Helper()
	j, err := OpenRollingJournal(filepath.Join(t.TempDir(), "evidence.db"), budget, nil)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, j.Close()) })
	f := evidencefixture.New(t)
	require.NoError(t, f.Store.ActivateSigning(2, f.Config))
	return j, f
}

func TestRollingBudgetDropsWholeRoundsAndKeepsPairs(t *testing.T) {
	j, f := rollingFixture(t, 0)
	vote := func(author string, round uint64) *Observation {
		return f.Observe(t, author, 2, round, true, 1)
	}
	first := vote("1", 12)
	_, err := j.Record(first)
	require.NoError(t, err)
	size, err := j.Used()
	require.NoError(t, err)
	j, _ = rollingFixture(t, 2*size+8)
	_, err = j.Record(first)
	require.NoError(t, err)
	_, err = j.Record(vote("2", 12))
	require.NoError(t, err)
	_, err = j.Record(vote("3", 12))
	require.ErrorIs(t, err, ErrBudget, "the current round cannot evict itself")
	_, err = j.Record(vote("1", 13))
	require.NoError(t, err)
	require.EqualValues(t, 13, j.OldestRound())
	require.EqualValues(t, 1, j.DroppedRounds())
	for _, author := range []string{"1", "2"} {
		rec, err := j.Get(Slot{author, 2, 12})
		require.NoError(t, err)
		require.Nil(t, rec)
	}
	_, err = j.Record(first)
	require.ErrorIs(t, err, ErrOldRound)
	_, err = j.Record(f.Observe(t, "1", 2, 13, true, 2))
	require.NoError(t, err)
	for round := uint64(14); round < 25; round++ {
		_, err = j.Record(vote("3", round))
		require.NoError(t, err)
	}
	rec, err := j.Get(Slot{"1", 2, 13})
	require.NoError(t, err)
	require.True(t, rec.Paired())
	require.EqualValues(t, 23, j.OldestRound())
	require.EqualValues(t, 10, j.DroppedRounds())
	c, err := Collect(j)
	require.NoError(t, err)
	require.Len(t, c.Pairs(), 1)
	require.Positive(t, c.Gaps)
	require.Len(t, c.Slots, 3)
	used, err := j.Used()
	require.NoError(t, err)
	require.LessOrEqual(t, used-j.PairBytes(), j.Budget())
}

func TestRollingObserverPairsImmediatelyAndBoundsFuture(t *testing.T) {
	j, f := rollingFixture(t, 0)
	round := uint64(12)
	o := NewObserver(j, f.Store, nil, 0).WithRound(func() uint64 { return round })
	for _, n := range []uint64{15, ^uint64(0)} {
		o.ProcessForTest(t.Context(), f.Vote(t, "1", 2, n, true, 1))
	}
	require.EqualValues(t, 2, o.Stats().Rejected)
	o.ProcessForTest(t.Context(), f.Vote(t, "1", 2, 12, true, 1))
	o.ProcessForTest(t.Context(), f.Vote(t, "1", 2, 12, true, 1))
	require.Equal(t, 1, o.PendingForTest())
	require.Zero(t, o.Stats().Kept)
	o.ProcessForTest(t.Context(), f.Vote(t, "1", 2, 12, true, 2))
	require.Zero(t, o.PendingForTest())
	require.EqualValues(t, 1, j.Conflicts())
	o.ProcessForTest(t.Context(), f.Vote(t, "2", 2, 14, true, 1))
	o.FlushForTest(t.Context())
	require.EqualValues(t, 14, j.OldestRound())
	o.ProcessForTest(t.Context(), f.Vote(t, "2", 2, 13, true, 1))
	require.Zero(t, o.PendingForTest())
	require.True(t, o.Coverage().Incomplete)
	round = 1013
	require.False(t, o.Coverage().Incomplete)
	require.True(t, o.Coverage().Short)
	round = 1513
	require.False(t, o.Coverage().Short)
}

func TestRollingReserveRefusalLeavesSinglesRecording(t *testing.T) {
	j, f := rollingFixture(t, 0)
	j.SetReserveForTest(1)
	o := NewObserver(j, f.Store, nil, 0).WithRound(func() uint64 { return 13 })
	o.ProcessForTest(t.Context(), f.Vote(t, "1", 2, 12, true, 1))
	o.ProcessForTest(t.Context(), f.Vote(t, "1", 2, 12, true, 2))
	require.EqualValues(t, 1, j.BudgetRefusals())
	require.Zero(t, j.Conflicts())
	o.ProcessForTest(t.Context(), f.Vote(t, "2", 2, 13, true, 1))
	o.FlushForTest(t.Context())
	require.EqualValues(t, 2, o.Stats().Kept)
	rec, err := j.Get(Slot{"1", 2, 12})
	require.NoError(t, err)
	require.False(t, rec.Paired())
}

func TestRollingReopensLegacyAndDamagedJournal(t *testing.T) {
	path := filepath.Join(t.TempDir(), "evidence.db")
	f := evidencefixture.New(t)
	require.NoError(t, f.Store.ActivateSigning(2, f.Config))
	db, err := boltdb.New(path)
	require.NoError(t, err)
	legacy, err := NewJournal(db, 0)
	require.NoError(t, err)
	for _, exec := range []byte{1, 2} {
		_, err = legacy.Record(f.Observe(t, "1", 2, 12, true, exec))
		require.NoError(t, err)
	}
	_, err = legacy.Record(f.Observe(t, "2", 2, 12, true, 1))
	require.NoError(t, err)
	require.NoError(t, db.Close())
	j, err := OpenRollingJournal(path, 0, nil)
	require.NoError(t, err)
	NewObserver(j, f.Store, nil, 0).FlushForTest(t.Context())
	require.EqualValues(t, 12, j.OldestRound())
	require.Positive(t, j.PairBytes())
	require.NoError(t, j.Close())
	j, err = OpenRollingJournal(path, 0, nil)
	require.NoError(t, err)
	require.EqualValues(t, 12, j.OldestRound())
	require.EqualValues(t, 1, j.Conflicts())
	require.NoError(t, j.Close())
	require.NoError(t, os.WriteFile(path, []byte("damaged"), 0600))
	j, err = OpenRollingJournal(path, 0, nil)
	require.NoError(t, err)
	defer j.Close()
	files, err := filepath.Glob(path + ".corrupt-*")
	require.NoError(t, err)
	require.Len(t, files, 1)
	_, err = j.Record(f.Observe(t, "2", 2, 13, true, 1))
	require.NoError(t, err)
}
