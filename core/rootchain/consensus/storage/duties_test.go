package storage

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/core/rootrecords"
)

// newSourceLog builds a small verified log with a prefix that a source state can commit: a retirement and an ack.
func newSourceLog(t *testing.T, n int) (rootrecords.State, []rootrecords.Record) {
	t.Helper()
	state := rootrecords.NewState(1, 10)
	var recs []rootrecords.Record
	for i := 0; i < n; i++ {
		var err error
		state, recs, err = appendRetirement(t, state, uint64(i+1), recs)
		require.NoError(t, err)
	}
	return state, recs
}

func appendRetirement(t *testing.T, s rootrecords.State, id uint64, prior []rootrecords.Record) (rootrecords.State, []rootrecords.Record, error) {
	t.Helper()
	ref := [32]byte{byte(id)}
	next, rec, err := s.Retire(id, 1, ref, 0, 10+id, 1000+id)
	if err != nil || rec == nil {
		return next, prior, err
	}
	return next, append(prior, *rec), nil
}

func TestRecordsDutyAccountsForTheCommittedPrefix(t *testing.T) {
	state, recs := newSourceLog(t, 3)

	got := RecordsDuty(state.Bytes(), recs)
	require.Equal(t, DutyRecords, got.Kind)
	require.Equal(t, DutyReconstructed, got.State, got.Detail)
	require.Equal(t, uint64(3), got.Work["records"])
	require.Equal(t, uint64(3), got.Work["retirements"])
	require.Nil(t, got.Missing)

	t.Run("a short prefix is a range, not a zero", func(t *testing.T) {
		got := RecordsDuty(state.Bytes(), recs[:1])
		require.Equal(t, DutyBackfilling, got.State)
		require.Equal(t, &DutyRange{From: 1, To: 2}, got.Missing)
		require.Equal(t, uint64(3), got.Work["records"], "the committed work is still reported")
	})

	t.Run("an omitted middle record is refused, not skipped", func(t *testing.T) {
		gaps := append([]rootrecords.Record{recs[0]}, recs[2])
		got := RecordsDuty(state.Bytes(), gaps)
		require.Equal(t, DutyMissing, got.State)
		require.Contains(t, got.Detail, "does not verify")
	})

	t.Run("an interrupted backfill resumes where it stopped", func(t *testing.T) {
		// The budget stops the replay after two records: the report names the range, and deriving again with the rest completes it.
		short := RecordsDuty(state.Bytes(), recs[:2])
		require.Equal(t, DutyBackfilling, short.State)
		require.Equal(t, &DutyRange{From: 2, To: 2}, short.Missing)
		full := RecordsDuty(state.Bytes(), recs)
		require.Equal(t, DutyReconstructed, full.State, full.Detail)
	})

	t.Run("a substituted tip is refused", func(t *testing.T) {
		other := []rootrecords.Record{recs[0], recs[1]}
		tail := recs[2]
		tail.ID = [32]byte{9}
		got := RecordsDuty(state.Bytes(), append(other, tail))
		require.Equal(t, DutyMissing, got.State)
		require.Contains(t, got.Detail, "does not verify")
	})

	t.Run("a prefix that ends at another tip is refused", func(t *testing.T) {
		// The prefix verifies link by link but its last ID is not the tip the state commits: the state is what a reader of the log
		// authenticates against, so the mismatch is a refusal.
		state2, recs2 := newSourceLog(t, 2)
		src, err := rootrecords.DecodeState(state2.Bytes())
		require.NoError(t, err)
		src.Tip = [32]byte{9}
		got := RecordsDuty(src.Bytes(), recs2)
		require.Equal(t, DutyMissing, got.State)
		require.Contains(t, got.Detail, "commits")
	})

	t.Run("more records than the state commits is refused", func(t *testing.T) {
		state2, recs2 := newSourceLog(t, 2)
		got := RecordsDuty(state2.Bytes(), append(recs2, recs2[len(recs2)-1]))
		require.Equal(t, DutyMissing, got.State)
	})

	t.Run("a state that does not decode is missing, not empty", func(t *testing.T) {
		got := RecordsDuty([]byte{0xff}, nil)
		require.Equal(t, DutyMissing, got.State)
		require.Contains(t, got.Detail, "does not decode")
	})

	t.Run("a generation without source state owes nothing", func(t *testing.T) {
		got := RecordsDuty(nil, nil)
		require.Equal(t, DutyReconstructed, got.State)
		require.Contains(t, got.Detail, "no P85 source state")
	})
}

func TestVRDutyAccountsForTheCommittedState(t *testing.T) {
	got := VRDuty(nil)
	require.Equal(t, DutyReconstructed, got.State)
	require.Contains(t, got.Detail, "no validator-registry source")

	got = VRDuty([]byte{0xff})
	require.Equal(t, DutyMissing, got.State)
	require.Contains(t, got.Detail, "does not decode")
}

func TestCustodyDutyNeedsAProofForOutstandingWork(t *testing.T) {
	state, recs := newSourceLog(t, 1)
	records := RecordsDuty(state.Bytes(), recs)
	require.Equal(t, DutyReconstructed, records.State)

	// A retirement is no custody-bound obligation: nothing is outstanding, so no proof is needed and the duty is complete.
	got := CustodyDuty(state.Bytes(), records, nil)
	require.Equal(t, DutyReconstructed, got.State, got.Detail)
	require.Zero(t, got.Work["pendingAcks"])
	require.Zero(t, got.Work["closures"])

	t.Run("a committed handoff awaiting its acknowledgement needs the proof", func(t *testing.T) {
		src, err := rootrecords.DecodeState(state.Bytes())
		require.NoError(t, err)
		committed, err := src.Commit(12, 2, 20, true, [32]byte{7})
		require.NoError(t, err)
		got := CustodyDuty(committed.Bytes(), records, nil)
		require.Equal(t, DutyMissing, got.State)
		require.Contains(t, got.Detail, "record cursor and reservations")
		require.Equal(t, uint64(1), got.Work["pendingAcks"])
	})

	t.Run("a proof that consumed more than the prefix commits is refused", func(t *testing.T) {
		src, err := rootrecords.DecodeState(state.Bytes())
		require.NoError(t, err)
		got := CustodyDuty(state.Bytes(), records, &CustodyFacts{Present: true, RecordCursor: src.Count + 1})
		require.Equal(t, DutyMissing, got.State)
		require.Contains(t, got.Detail, "consumed")
	})

	t.Run("a proof at the committed prefix completes it", func(t *testing.T) {
		src, err := rootrecords.DecodeState(state.Bytes())
		require.NoError(t, err)
		got := CustodyDuty(state.Bytes(), records, &CustodyFacts{Present: true, RecordCursor: src.Count, Reservations: 2, Sessions: 1})
		require.Equal(t, DutyReconstructed, got.State, got.Detail)
		require.Equal(t, uint64(2), got.Work["reservations"])
		require.Equal(t, uint64(1), got.Work["sessions"])
	})

	t.Run("an unproven fact set is not a proof", func(t *testing.T) {
		src, err := rootrecords.DecodeState(state.Bytes())
		require.NoError(t, err)
		committed, err := src.Commit(12, 2, 20, true, [32]byte{7})
		require.NoError(t, err)
		got := CustodyDuty(committed.Bytes(), records, &CustodyFacts{})
		require.Equal(t, DutyMissing, got.State)
		require.Contains(t, got.Detail, "not proven")
	})

	t.Run("a generation without source state owes nothing", func(t *testing.T) {
		got := CustodyDuty(nil, DutyStatus{Kind: DutyRecords, State: DutyReconstructed}, nil)
		require.Equal(t, DutyReconstructed, got.State)
	})
}

func TestDutySummaryNamesEveryObserver(t *testing.T) {
	d := Duties{Duties: []DutyStatus{
		{Kind: DutyRecords, State: DutyBackfilling},
		{Kind: DutyVR, State: DutyReconstructed},
		{Kind: DutyCustody, State: DutyMissing},
	}}
	require.Equal(t, "custody=missing records=backfilling vr=reconstructed", d.Summary())
}
