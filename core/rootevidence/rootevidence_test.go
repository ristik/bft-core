package rootevidence_test

import (
	"context"
	"errors"
	. "github.com/unicitynetwork/bft-core/core/rootevidence"
	evidencefixture "github.com/unicitynetwork/bft-core/internal/testutils/evidence"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/core/keyvaluedb/boltdb"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/votesig"
)

func newFixture(t *testing.T) *evidencefixture.Fixture {
	t.Helper()
	f := evidencefixture.New(t)
	require.NoError(t, f.Store.ActivateSigning(2, f.Config))
	return f
}

func TestObserve(t *testing.T) {
	f := newFixture(t)

	t.Run("a committing and a non-committing statement are normalized with their original signatures", func(t *testing.T) {
		for _, committing := range []bool{true, false} {
			v := f.Vote(t, "1", 2, 12, committing, 0x5e)
			o, err := Observe(v, f.Store)
			require.NoError(t, err)
			require.Equal(t, Slot{Author: "1", Epoch: 2, Round: 12}, o.Slot())
			require.EqualValues(t, 11, o.S.Parent)
			require.Equal(t, []byte(v.Signature), o.S.Signature)
			require.Equal(t, committing, o.S.Committing)
			if committing {
				require.Equal(t, []byte(v.SealSignature), o.S.SealSignature)
				require.EqualValues(t, 11, o.S.CommitRound)
				require.EqualValues(t, 2, o.S.CommitEpoch)
			} else {
				require.Empty(t, o.S.SealSignature)
				require.Empty(t, o.S.CommitHash)
			}
			require.NotEmpty(t, o.S.PV)
			require.NotEmpty(t, o.Key)
		}
	})

	t.Run("the transport context is not part of the statement", func(t *testing.T) {
		// no high QC at all: the vote does not verify as a consensus message, its signed statement is genuine and is kept
		v := f.Vote(t, "1", 2, 12, true, 0x5e)
		require.Error(t, v.Verify(f.Store))
		_, err := Observe(v, f.Store)
		require.NoError(t, err)
	})

	t.Run("refused: a forged signature, a legacy vote, another author's signature", func(t *testing.T) {
		v := f.Vote(t, "1", 2, 12, true, 0x5e)
		v.Signature[10] ^= 1
		_, err := Observe(v, f.Store)
		require.ErrorIs(t, err, votesig.ErrBadSignature)

		v = f.Vote(t, "1", 2, 12, true, 0x5e)
		v.SealSignature[10] ^= 1
		_, err = Observe(v, f.Store)
		require.ErrorIs(t, err, votesig.ErrBadSignature, "the seal signature is checked on its own")

		v = f.Vote(t, "1", 2, 12, false, 0x5e)
		v.Author = "2"
		_, err = Observe(v, f.Store)
		require.ErrorIs(t, err, votesig.ErrBadSignature)

		v = f.Vote(t, "1", 2, 12, false, 0x5e)
		v.Scheme, v.SealSignature = 0, nil
		_, err = Observe(v, f.Store)
		require.ErrorIs(t, err, votesig.ErrScheme)

		_, err = Observe(nil, f.Store)
		require.ErrorIs(t, err, ErrUnsupported)
		_, err = Observe(&abdrc.VoteMsg{}, f.Store)
		require.ErrorIs(t, err, ErrUnsupported)
	})

	t.Run("an epoch that is not domain-bound is not kept", func(t *testing.T) {
		v := f.Vote(t, "1", 1, 5, false, 0x5e) // epoch 1 signs with the legacy scheme
		_, err := Observe(v, f.Store)
		require.Error(t, err)
	})
}

func TestJournalSlots(t *testing.T) {
	f := newFixture(t)
	j := evidencefixture.NewJournal(t, 0)
	a := f.Observe(t, "1", 2, 12, true, 0x01)
	b := f.Observe(t, "1", 2, 12, true, 0x02)
	c := f.Observe(t, "1", 2, 12, true, 0x03)

	res, err := j.Record(a)
	require.NoError(t, err)
	require.Equal(t, Stored, res)
	res, err = j.Record(a)
	require.NoError(t, err)
	require.Equal(t, Duplicate, res, "replay is idempotent")
	rec, err := j.Get(a.Slot())
	require.NoError(t, err)
	require.False(t, rec.Paired())

	res, err = j.Record(b)
	require.NoError(t, err)
	require.Equal(t, Paired, res)
	res, err = j.Record(b)
	require.NoError(t, err)
	require.Equal(t, Duplicate, res)
	res, err = j.Record(a)
	require.NoError(t, err)
	require.Equal(t, Duplicate, res, "the other half again")
	res, err = j.Record(c)
	require.NoError(t, err)
	require.EqualValues(t, 1, j.Conflicts())
	require.Equal(t, AlreadyPaired, res, "a third variant adds no offence and is not kept")

	rec, err = j.Get(a.Slot())
	require.NoError(t, err)
	require.True(t, rec.Paired())
	require.Equal(t, a.S.Digest(), rec.First.Digest())
	require.Equal(t, b.S.Digest(), rec.Second.Digest())
	require.EqualValues(t, 1, rec.FirstSeq)
	require.EqualValues(t, 2, rec.PairSeq)

	// other slots are independent: another author, another round, another epoch
	for _, o := range []*Observation{f.Observe(t, "2", 2, 12, true, 0x02), f.Observe(t, "1", 2, 13, true, 0x02)} {
		res, err = j.Record(o)
		require.NoError(t, err)
		require.Equal(t, Stored, res)
	}
}

func TestSplitConflictNeedsBothJournals(t *testing.T) {
	f := newFixture(t)
	left, right := evidencefixture.NewJournal(t, 0), evidencefixture.NewJournal(t, 0)
	for i, j := range []*Journal{left, right} {
		res, err := j.Record(f.Observe(t, "1", 2, 12, true, byte(i+1)))
		require.NoError(t, err)
		require.Equal(t, Stored, res)
		require.Zero(t, j.Conflicts())
		alone, err := Collect(j)
		require.NoError(t, err)
		require.Empty(t, alone.Pairs())
	}
	combined, err := Collect(left, right)
	require.NoError(t, err)
	require.Len(t, combined.Pairs(), 1)
	require.Zero(t, combined.Gaps)
}

func TestJournalSurvivesRestart(t *testing.T) {
	f := newFixture(t)
	path := filepath.Join(t.TempDir(), "evidence.db")
	db, err := boltdb.New(path)
	require.NoError(t, err)
	j, err := NewJournal(db, 0)
	require.NoError(t, err)
	a, b := f.Observe(t, "1", 2, 12, true, 0x01), f.Observe(t, "1", 2, 12, true, 0x02)
	_, err = j.Record(a)
	require.NoError(t, err)
	_, err = j.Record(b)
	require.NoError(t, err)
	require.NoError(t, db.Close())

	db, err = boltdb.New(path)
	require.NoError(t, err)
	defer db.Close()
	j, err = NewJournal(db, 0)
	require.NoError(t, err)
	rec, err := j.Get(a.Slot())
	require.NoError(t, err)
	require.NotNil(t, rec)
	require.True(t, rec.Paired())
	next, err := j.NextSeq()
	require.NoError(t, err)
	require.EqualValues(t, 1, j.Conflicts())
	require.EqualValues(t, 2, next, "sequence numbers continue across a restart")
	res, err := j.Record(f.Observe(t, "2", 2, 12, false, 0x01))
	require.NoError(t, err)
	require.Equal(t, Stored, res)
	next, _ = j.NextSeq()
	require.EqualValues(t, 3, next)
}

func TestJournalBudget(t *testing.T) {
	f := newFixture(t)
	first := f.Observe(t, "1", 2, 12, true, 0x01)
	j := evidencefixture.NewJournal(t, 0)
	_, err := j.Record(first)
	require.NoError(t, err)
	one, err := j.Used()
	require.NoError(t, err)
	require.NotZero(t, one)

	j = evidencefixture.NewJournal(t, one+one/2) // room for one statement and a half
	_, err = j.Record(first)
	require.NoError(t, err)
	_, err = j.Record(f.Observe(t, "2", 2, 12, true, 0x01))
	require.ErrorIs(t, err, ErrBudget)
	rec, err := j.Get(Slot{Author: "2", Epoch: 2, Round: 12})
	require.NoError(t, err)
	require.Nil(t, rec, "the refused statement is not stored")
	next, _ := j.NextSeq()
	require.EqualValues(t, 1, next)
	// the held record is untouched and a pruned one frees its room
	require.NoError(t, j.Delete(first.Slot()))
	used, _ := j.Used()
	require.Zero(t, used)
	_, err = j.Record(f.Observe(t, "2", 2, 12, true, 0x01))
	require.NoError(t, err)
}

func TestBudgetRefusalSurvivesRestartInStatusExportAndCollection(t *testing.T) {
	f := newFixture(t)
	path := filepath.Join(t.TempDir(), "evidence.db")
	open := func(budget uint64) (*boltdb.BoltDB, *Journal) {
		db, err := boltdb.New(path)
		require.NoError(t, err)
		j, err := NewJournal(db, budget)
		require.NoError(t, err)
		return db, j
	}
	db, j := open(0)
	for round := uint64(10); round < 10+MaxPageRecords; round++ {
		_, err := j.Record(f.Observe(t, "1", 2, round, true, 1))
		require.NoError(t, err)
	}
	require.NoError(t, db.Close())

	db, j = open(1) // reopening below the recorded usage must not evict any evidence
	duplicate, err := j.Record(f.Observe(t, "1", 2, 10, true, 1))
	require.NoError(t, err)
	require.Equal(t, Duplicate, duplicate)
	o := NewObserver(j, f.Store, nil, 1)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); o.Run(ctx) }()
	refused := f.Vote(t, "2", 2, 12, true, 1)
	o.Offer(refused)
	marked := func() bool { return j.BudgetRefusals() == 1 }
	require.Eventually(t, marked, time.Second, time.Millisecond)
	cancel()
	<-done
	require.EqualValues(t, 1, o.Gaps(), "one refusal counts once while the original observer is alive")
	require.NoError(t, db.Close())

	db, j = open(0)
	defer db.Close()
	lines := make(chan map[string]any, 16)
	o = NewObserver(j, f.Store, slog.New(captureHandler{lines}), 1)
	require.EqualValues(t, 1, o.Gaps())
	require.False(t, o.Healthy())
	status, stop := context.WithCancel(t.Context())
	stop()
	o.LogStats(status, time.Hour)
	line := <-lines
	require.Equal(t, false, line["healthy"])
	require.EqualValues(t, 1, line["budgetRefusals"])
	end, err := j.Export(MaxPageRecords, 0)
	require.NoError(t, err)
	require.Empty(t, end.Records)
	require.True(t, end.Gap, "a refusal is visible even on an empty tail")
	require.EqualValues(t, 1, end.BudgetRefusals)
	require.EqualValues(t, MaxPageRecords, end.NextSeq)

	observation, err := Observe(refused, f.Store)
	require.NoError(t, err)
	res, err := j.Record(observation)
	require.NoError(t, err)
	require.Equal(t, Stored, res)
	col, err := Collect(j)
	require.NoError(t, err)
	require.Len(t, col.Slots, MaxPageRecords+1)
	require.Equal(t, 1, col.Gaps, "two export pages still count one budget coverage gap")
	require.EqualValues(t, 1, col.BudgetRefusals)
}

func TestExportPagesAndGaps(t *testing.T) {
	f := newFixture(t)
	j := evidencefixture.NewJournal(t, 0)
	for r := uint64(10); r < 10+MaxPageRecords+6; r++ {
		_, err := j.Record(f.Observe(t, "1", 2, r, false, 0x01))
		require.NoError(t, err)
	}
	p, err := j.Export(0, 0)
	require.NoError(t, err)
	require.Len(t, p.Records, MaxPageRecords, "a page is clamped")
	require.True(t, p.More)
	require.False(t, p.Gap)
	require.EqualValues(t, 1, p.OldestSeq)
	require.EqualValues(t, MaxPageRecords, p.NextSeq)

	p2, err := j.Export(p.NextSeq, 0)
	require.NoError(t, err)
	require.Len(t, p2.Records, 6)
	require.False(t, p2.More)
	require.EqualValues(t, MaxPageRecords+6, p2.NextSeq)

	end, err := j.Export(p2.NextSeq, 0)
	require.NoError(t, err)
	require.Empty(t, end.Records)
	require.False(t, end.Gap, "an empty tail is complete")

	small, err := j.Export(0, 5)
	require.NoError(t, err)
	require.Len(t, small.Records, 5)

	// pruned events are a declared gap, never an apparently complete empty page
	for r := uint64(10); r < 20; r++ {
		require.NoError(t, j.Delete(Slot{Author: "1", Epoch: 2, Round: r}))
	}
	g, err := j.Export(0, 0)
	require.NoError(t, err)
	require.True(t, g.Gap)
	require.EqualValues(t, 11, g.OldestSeq)
	require.Len(t, g.Records, MaxPageRecords+6-10)
	require.EqualValues(t, MaxPageRecords+6, g.NextSeq, "the cursor moves on past the gap")
	past, err := j.Export(10, 0)
	require.NoError(t, err)
	require.False(t, past.Gap, "a consumer already beyond the pruned events has no gap")
	require.Len(t, past.Records, MaxPageRecords+6-10)
}

func TestObserverTapIsIndependentOfConsensusAdmission(t *testing.T) {
	f := newFixture(t)
	j := evidencefixture.NewJournal(t, 0)
	o := NewObserver(j, f.Store, nil, 8)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go o.Run(ctx)

	// the two halves of an offence: neither carries a high QC (not admissible to consensus), and they arrive in any order
	o.Offer(f.Vote(t, "3", 2, 15, true, 0x0b))
	o.Offer(f.Vote(t, "3", 2, 15, true, 0x0a))
	require.Eventually(t, func() bool {
		rec, err := j.Get(Slot{Author: "3", Epoch: 2, Round: 15})
		return err == nil && rec != nil && rec.Paired() && o.Stats().Kept == 2
	}, 5*time.Second, 10*time.Millisecond)
	require.Equal(t, Stats{Kept: 2, Conflicts: 1}, o.Stats())
	require.True(t, o.Healthy())

	// a vote that does not verify is counted, never kept
	bad := f.Vote(t, "3", 2, 16, false, 0x01)
	bad.Signature[5] ^= 1
	o.Offer(bad)
	require.Eventually(t, func() bool { return o.Stats().Rejected == 1 }, 5*time.Second, 10*time.Millisecond)
	rec, err := j.Get(Slot{Author: "3", Epoch: 2, Round: 16})
	require.NoError(t, err)
	require.Nil(t, rec)

	// a nil observer is a valid tap
	var none *Observer
	none.Offer(f.Vote(t, "3", 2, 17, false, 0x01))
	require.Zero(t, none.Gaps())
}

func TestObserverOverflowAndFailureAreExplicitGaps(t *testing.T) {
	f := newFixture(t)

	// no worker: the queue fills and the overflow is counted, the caller never blocks
	o := NewObserver(evidencefixture.NewJournal(t, 0), f.Store, nil, 2)
	for i := 0; i < 5; i++ {
		o.Offer(f.Vote(t, "1", 2, uint64(10+i), false, 0x01))
	}
	require.EqualValues(t, 3, o.Stats().Dropped)
	require.False(t, o.Healthy())

	// a journal that cannot take the record: counted, not kept, not silent
	j := evidencefixture.NewJournal(t, 10) // smaller than any record
	o = NewObserver(j, f.Store, nil, 4)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go o.Run(ctx)
	o.Offer(f.Vote(t, "1", 2, 10, false, 0x01))
	require.Eventually(t, func() bool { return o.Stats().Failed == 1 }, 5*time.Second, 10*time.Millisecond)
	require.False(t, o.Healthy())
}

func TestRetention(t *testing.T) {
	terms := Terms{EvidenceWindow: 100, SuffixEvidenceWindow: 50}
	cur := Assignment{OffsetSet: true, Offset: 1000, FirstRound: 10, HKnown: true, HRound: 40, Closed: true, PClose: 2000}
	for _, c := range []struct {
		name     string
		a        Assignment
		progress uint64
		round    uint64
		prune    bool
	}{
		{"ordinary: the cutoff is inclusive", cur, 1000 + 5 + 100, 15, false},
		{"ordinary: one past the cutoff", cur, 1000 + 5 + 100 + 1, 15, true},
		{"ordinary: the last ordinary round H is ordinary", cur, 1000 + 30 + 100 + 1, 40, true},
		{"suffix: the cutoff is inclusive", cur, 2000 + 50, 41, false},
		{"suffix: one past", cur, 2000 + 50 + 1, 41, true},
		{"suffix: no expiry before the closure however late", func() Assignment { a := cur; a.Closed = false; return a }(), 1 << 40, 41, false},
		{"H unknown: the vote may become a suffix vote, however late", func() Assignment { a := cur; a.HKnown = false; return a }(), 1 << 40, 15, false},
		{"not activated", Assignment{}, 1 << 40, 15, false},
		{"before the first round: never admissible", cur, 0, 9, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, reason := Retention(c.a, terms, c.progress, c.round)
			require.Equal(t, c.prune, got, reason)
			require.NotEmpty(t, reason)
		})
	}
}

func TestJournalPrune(t *testing.T) {
	f := newFixture(t)
	j := evidencefixture.NewJournal(t, 0)
	for r := uint64(10); r < 15; r++ {
		_, err := j.Record(f.Observe(t, "1", 2, r, false, 0x01))
		require.NoError(t, err)
	}
	boom := errors.New("view unavailable")
	n, err := j.Prune(func(r *SlotRecord) (bool, error) {
		switch r.Round {
		case 10, 11:
			return true, nil
		case 12:
			return true, boom // an unverifiable view keeps the record
		}
		return false, nil
	})
	require.ErrorIs(t, err, boom)
	require.Equal(t, 2, n)
	for r, want := range map[uint64]bool{10: false, 11: false, 12: true, 13: true, 14: true} {
		rec, gerr := j.Get(Slot{Author: "1", Epoch: 2, Round: r})
		require.NoError(t, gerr)
		require.Equal(t, want, rec != nil, "round %d", r)
	}
}

// A pruned event in the interior of the journal (events above it remain) is a gap for a consumer whose cursor lies below it, and only for it.
func TestExportReportsAnInteriorHole(t *testing.T) {
	f := newFixture(t)
	j := evidencefixture.NewJournal(t, 0)
	for r := uint64(10); r < 16; r++ { // events 1..6
		_, err := j.Record(f.Observe(t, "1", 2, r, false, 0x01))
		require.NoError(t, err)
	}
	require.NoError(t, j.Delete(Slot{Author: "1", Epoch: 2, Round: 13})) // event 4

	below, err := j.Export(2, 0)
	require.NoError(t, err)
	require.True(t, below.Gap, "event 4 lies above the cursor and is gone")
	require.EqualValues(t, 1, below.OldestSeq, "the oldest held event is unchanged: the hole is not a pruned prefix")
	require.Len(t, below.Records, 3, "events 3, 5 and 6 remain")

	from0, err := j.Export(0, 0)
	require.NoError(t, err)
	require.True(t, from0.Gap)

	at, err := j.Export(4, 0)
	require.NoError(t, err)
	require.False(t, at.Gap, "a cursor at or beyond the hole has missed nothing")
	require.Len(t, at.Records, 2)
}

type captureHandler struct{ lines chan map[string]any }

func (h captureHandler) Enabled(context.Context, slog.Level) bool { return true }
func (h captureHandler) Handle(_ context.Context, r slog.Record) error {
	m := map[string]any{"msg": r.Message}
	r.Attrs(func(a slog.Attr) bool { m[a.Key] = a.Value.Any(); return true })
	h.lines <- m
	return nil
}
func (h captureHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h captureHandler) WithGroup(string) slog.Handler      { return h }

// The observer's counters are readable from the root's log: periodically and once more when the context ends, with the gaps named.
func TestObserverLogsItsCounters(t *testing.T) {
	f := newFixture(t)
	lines := make(chan map[string]any, 16)
	o := NewObserver(evidencefixture.NewJournal(t, 0), f.Store, slog.New(captureHandler{lines}), 1)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { o.LogStats(ctx, 5*time.Millisecond); close(done) }()
	first := <-lines
	require.Equal(t, "evidence observer stats", first["msg"])
	require.EqualValues(t, 0, first["voteConflicts"])
	require.EqualValues(t, 0, first["dropped"])
	require.EqualValues(t, 0, first["failed"])
	require.Equal(t, true, first["healthy"])
	// a full queue is a gap and the line says so (the worker is not running: the queue of one fills)
	o.Offer(f.Vote(t, "1", 2, 12, false, 1))
	o.Offer(f.Vote(t, "1", 2, 12, false, 2))
	require.Eventually(t, func() bool {
		select {
		case l := <-lines:
			return l["dropped"] == uint64(1) && l["healthy"] == false
		default:
			return false
		}
	}, time.Second, 2*time.Millisecond)
	cancel()
	<-done
	var last map[string]any
	for len(lines) > 0 {
		last = <-lines
	}
	require.NotNil(t, last, "a final line is logged when the context ends")
	require.EqualValues(t, 1, last["dropped"])
}

func TestObserverWarnsWhenEvidenceBudgetReachesEightyPercent(t *testing.T) {
	f := newFixture(t)
	first := f.Observe(t, "1", 2, 12, true, 1)
	second := f.Observe(t, "2", 2, 12, true, 1)
	probe := evidencefixture.NewJournal(t, 0)
	_, err := probe.Record(first)
	require.NoError(t, err)
	size, err := probe.Used()
	require.NoError(t, err)
	budget := size * 5 / 2
	journal := evidencefixture.NewJournal(t, budget)
	_, err = journal.Record(first)
	require.NoError(t, err)
	lines := make(chan map[string]any, 16)
	o := NewObserver(journal, f.Store, slog.New(captureHandler{lines}), 1)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { o.LogStats(ctx, 10*time.Millisecond); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	require.Eventually(t, func() bool {
		select {
		case line := <-lines:
			return line["msg"] == "evidence observer stats"
		default:
			return false
		}
	}, time.Second, time.Millisecond)
	// Let the first sampling call finish checking the below-threshold value.
	// Its usage was already read by the time the stats message was emitted.
	_, err = journal.Record(second)
	require.NoError(t, err)
	var warning map[string]any
	require.Eventually(t, func() bool {
		select {
		case line := <-lines:
			if line["msg"] == "evidence journal at or above 80% of its budget" {
				warning = line
			}
		default:
		}
		return warning != nil
	}, time.Second, time.Millisecond)
	require.Equal(t, budget, warning["budgetBytes"])
	require.Equal(t, size*2, warning["usedBytes"])
	require.Equal(t, budget-size*2, warning["remainingBytes"])
	require.Positive(t, warning["estimatedSecondsRemaining"])
}
