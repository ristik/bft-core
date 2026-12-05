package rootevidence_test

import (
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/keyvaluedb/memorydb"
	. "github.com/unicitynetwork/bft-core/core/rootevidence"
	"github.com/unicitynetwork/bft-core/internal/testutils/epochclock"
	evidencefixture "github.com/unicitynetwork/bft-core/internal/testutils/evidence"
	"github.com/unicitynetwork/bft-go-base/types"
)

func TestFourWeekEvidenceKeepsOriginalsUntilHAndExpiresAtInclusiveRoundCutoffs(t *testing.T) {
	f := newFixture(t)
	j := evidencefixture.NewJournal(t, 0)
	const first, offset = uint64(10), uint64(7_000)
	h := first + epochclock.Rounds - 1
	closeProgress := offset + epochclock.Rounds - 1
	for _, round := range []uint64{first, h, h + 1} {
		_, err := j.Record(f.Observe(t, "1", 2, round, true, 1))
		require.NoError(t, err)
	}
	terms := Terms{EvidenceWindow: 1_000, SuffixEvidenceWindow: 1_000}
	a := Assignment{OffsetSet: true, FirstRound: first, Offset: offset, HRound: h}
	prune := func(progress uint64, want int) {
		t.Helper()
		n, err := j.Prune(func(r *SlotRecord) (bool, error) {
			drop, _ := Retention(a, terms, progress, r.Round)
			return drop, nil
		})
		require.NoError(t, err)
		require.Equal(t, want, n)
	}
	require.EqualValues(t, 2_419_200, epochclock.Rounds)
	prune(closeProgress, 0) // H is still unknown after four weeks
	a.HKnown = true
	prune(closeProgress, 1) // the earliest ordinary vote was inside the live epoch
	prune(closeProgress+terms.EvidenceWindow, 0)
	prune(closeProgress+terms.EvidenceWindow+1, 1)
	a.PClose = closeProgress + epochclock.Rounds
	prune(a.PClose, 0) // no suffix expiry before authenticated closure
	a.Closed = true
	prune(a.PClose+terms.SuffixEvidenceWindow, 0)
	prune(a.PClose+terms.SuffixEvidenceWindow+1, 1)
}

func TestFourWeekEvidenceBudgetProjectsLegacySaturationAndAcceptsSizedEpoch(t *testing.T) {
	f := newFixture(t)
	original := f.Observe(t, "1", 2, 10, true, 1)
	// Conservative rounded per-round encoded volumes from the #1499 measurements
	// (5.51 GiB for four and 28.91 GiB for 21 over four weeks).
	const fourBytesPerRound, twentyOneBytesPerRound = uint64(2_446), uint64(12_832)
	for _, tc := range []struct {
		name                      string
		budget, perRound, fillsBy uint64
	}{
		{"legacy 1 GiB with four authors fills within six days", 1 << 30, fourBytesPerRound, 6 * epochclock.RoundsPerDay},
		{"legacy 1 GiB with 21 authors fills within one day", 1 << 30, twentyOneBytesPerRound, epochclock.RoundsPerDay},
		{"6 GiB with four authors covers day 28", 6 << 30, fourBytesPerRound, 0},
		{"32 GiB with 21 authors covers day 28", 32 << 30, twentyOneBytesPerRound, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := memorydb.New()
			j, err := NewJournal(db, tc.budget)
			require.NoError(t, err)
			_, err = j.Record(original)
			require.NoError(t, err)
			capacityRounds := tc.budget / tc.perRound
			if tc.fillsBy > 0 {
				require.Less(t, capacityRounds, tc.fillsBy)
			} else {
				require.Greater(t, capacityRounds, epochclock.Rounds)
			}
			lastRound := min(capacityRounds, epochclock.Rounds)
			last := f.Observe(t, "2", 2, 10+lastRound, true, 1)
			encoded, err := types.Cbor.Marshal(last)
			require.NoError(t, err)
			// Inject the projected history's byte counter instead of writing GiB
			// of records. Record still performs the real byte-cap check.
			held := lastRound * tc.perRound
			if capacityRounds < epochclock.Rounds {
				held = tc.budget
			}
			require.NoError(t, db.Write([]byte("m/bytes"), held-uint64(len(encoded))))
			_, err = j.Record(last)
			require.NoError(t, err)
			used, err := j.Used()
			require.NoError(t, err)
			require.Equal(t, held, used)
			if capacityRounds < epochclock.Rounds {
				next := f.Observe(t, "2", 2, last.Round+1, true, 1)
				_, err = j.Record(next)
				require.ErrorIs(t, err, ErrBudget)
				rec, err := j.Get(next.Slot())
				require.NoError(t, err)
				require.Nil(t, rec)
				used, err = j.Used()
				require.NoError(t, err)
				require.Equal(t, tc.budget, used)
			}
			rec, err := j.Get(original.Slot())
			require.NoError(t, err)
			require.NotNil(t, rec)
			require.Equal(t, original.S, rec.First)
		})
	}
}
