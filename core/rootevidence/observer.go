package rootevidence

import (
	"cmp"
	"context"
	"errors"
	"log/slog"
	"slices"
	"sync/atomic"
	"time"

	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/trustbase"
)

// DefaultQueue is the number of received votes the observer holds between the network and its worker.
const DefaultQueue = 1024

// Observer is the ingress tap of the evidence service. Offer is called with every decoded vote before any consensus filter; it never blocks
// and never fails the caller: the vote is queued for a single worker that verifies the signed statement and commits it to the journal. A full
// queue or a failed journal write is an explicit coverage gap (Gaps, Healthy), never an error of consensus and never a silent success.
type Observer struct {
	journal         *Journal
	tbs             *trustbase.TrustBaseStore
	log             *slog.Logger
	queue           chan *abdrc.VoteMsg
	initialRefusals atomic.Uint64
	open            func(context.Context) error
	disabled        atomic.Bool
	cuts            CertificateSource
	round           func() uint64
	pending         map[Slot]*Observation
	cursor          *certificateScan

	dropped  atomic.Uint64 // votes lost because the queue was full
	failed   atomic.Uint64 // failed writes without a durably recorded refusal
	rejected atomic.Uint64 // votes without a verifying statement
	kept     atomic.Uint64
}

// NewObserver creates an observer over the journal. queue is the queue length (0 selects DefaultQueue).
func NewObserver(j *Journal, tbs *trustbase.TrustBaseStore, log *slog.Logger, queue int) *Observer {
	if queue <= 0 {
		queue = DefaultQueue
	}
	if log == nil {
		log = slog.Default()
	}
	o := &Observer{pending: make(map[Slot]*Observation), journal: j, tbs: tbs, log: log, queue: make(chan *abdrc.VoteMsg, queue)}
	o.initialRefusals.Store(j.BudgetRefusals())
	return o
}

// NewRollingObserver defers all file access, including crash recovery, to Run.
func NewRollingObserver(path string, budget uint64, tbs *trustbase.TrustBaseStore, log *slog.Logger, check JournalCheck) *Observer {
	j := newRollingJournal(budget)
	o := NewObserver(j, tbs, log, 0)
	o.open = func(ctx context.Context) error {
		if err := j.openRolling(ctx, path, o.log, check); err != nil {
			return err
		}
		o.initialRefusals.Store(j.BudgetRefusals())
		return nil
	}
	return o
}

func (o *Observer) disable(err error) {
	if o.disabled.CompareAndSwap(false, true) {
		o.failed.Add(1)
		o.log.Error("root vote evidence recording disabled", "error", err)
	}
}

// Journal is the observer's local store, used for monitoring.
func (o *Observer) Journal() *Journal { return o.journal }

// WithRound supplies the local pacemaker's atomic round before the worker starts.
func (o *Observer) WithRound(current func() uint64) *Observer {
	o.round = current
	return o
}

const (
	maxFutureRounds = 2
	// Both genesis policy windows are 1,000 ordinary progress rounds.
	genesisWindow = 1000
	minimumSpan   = genesisWindow * 3 / 2
)

func (o *Observer) inRange(round uint64) bool {
	if o.round == nil {
		return true
	}
	current := o.round()
	return round >= o.journal.OldestRound() && (round <= current || round-current <= maxFutureRounds)
}

// Coverage describes the retained single-vote span, independent of historical
// export gaps. The genesis window is an operational target, never a deletion rule.
type Coverage struct {
	OldestRound   uint64 `json:"oldestRound"`
	SpanRounds    uint64 `json:"spanRounds"`
	DroppedRounds uint64 `json:"droppedRounds"`
	Incomplete    bool   `json:"incomplete"`
	Short         bool   `json:"short"`
	Disabled      bool   `json:"disabled"`
	StoreFailures uint64 `json:"storeFailures"`
}

func (o *Observer) Coverage() Coverage {
	if o.disabled.Load() {
		return Coverage{Disabled: true, StoreFailures: 1, Incomplete: true, Short: true}
	}
	if o.round == nil || o.journal.rolling == nil {
		return Coverage{}
	}
	state := o.journal.rolling.state.Load()
	var span uint64
	if current := o.round(); state.Oldest != 0 && current >= state.Oldest {
		span = current - state.Oldest + 1
	}
	return Coverage{OldestRound: state.Oldest, SpanRounds: span, DroppedRounds: state.Dropped,
		Incomplete: span < genesisWindow, Short: span < minimumSpan}
}

// Offer queues a vote for observation. A nil observer ignores it, so the tap can stay in the consensus path unconditionally.
func (o *Observer) Offer(v *abdrc.VoteMsg) {
	if o == nil || v == nil || o.disabled.Load() {
		return
	}
	select {
	case o.queue <- v:
	default:
		o.dropped.Add(1)
	}
}

// Run processes the queue until the context ends.
func (o *Observer) Run(ctx context.Context) {
	if o.open != nil {
		if err := o.open(ctx); err != nil {
			if ctx.Err() == nil {
				o.disable(err)
			}
			return
		}
		defer func() {
			if err := o.journal.Close(); err != nil {
				o.disable(err)
			}
		}()
	}
	var tick <-chan time.Time
	if o.cuts != nil || o.journal.rolling != nil {
		interval := 250 * time.Millisecond
		if o.journal.rolling != nil {
			interval = time.Second
			defer func() {
				if !o.disabled.Load() {
					o.flush(context.WithoutCancel(ctx))
				}
			}()
		}
		timer := time.NewTicker(interval)
		defer timer.Stop()
		tick = timer.C
	}
	if o.cuts != nil {
		o.cursor = &certificateScan{backfill: true}
	}
	for !o.disabled.Load() {
		select {
		case <-ctx.Done():
			return
		case v := <-o.queue:
			o.process(ctx, v)
		case <-tick:
			if o.cursor != nil {
				if err := o.scanCertificates(ctx, o.cursor); err != nil && ctx.Err() == nil {
					if o.storeFailed(err) {
						return
					}
					o.log.ErrorContext(ctx, "evidence certificate scan will retry", "error", err)
				}
			}
			if o.journal.rolling != nil {
				o.flush(ctx)
			}
		}
	}
}

func (o *Observer) storeFailed(err error) bool {
	if o.journal.rolling != nil && o.journal.rolling.poisoned.Load() {
		o.disable(err)
		return true
	}
	return false
}

func (o *Observer) flush(ctx context.Context) {
	batch := make([]*Observation, 0, len(o.pending))
	for _, obs := range o.pending {
		batch = append(batch, obs)
	}
	slices.SortFunc(batch, func(a, b *Observation) int { return cmp.Compare(a.Round, b.Round) })
	kept, err := o.journal.writeBatch(batch, o.cursor)
	o.kept.Add(kept)
	if err != nil {
		if o.storeFailed(err) {
			return
		}
		if err != ErrBudget {
			o.failed.Add(1)
		}
		o.log.ErrorContext(ctx, "evidence journal batch incomplete", "error", err)
	}
	clear(o.pending)
}

func (o *Observer) held(slot Slot) (*SlotRecord, error) {
	if obs := o.pending[slot]; obs != nil {
		return &SlotRecord{Author: obs.Author, Key: obs.Key, Epoch: obs.Epoch, Round: obs.Round, First: obs.S}, nil
	}
	return o.journal.Get(slot)
}

func (o *Observer) process(ctx context.Context, v *abdrc.VoteMsg) {
	if v.VoteInfo != nil && !o.inRange(v.VoteInfo.RoundNumber) {
		o.rejected.Add(1)
		return
	}
	obs, err := Observe(v, o.tbs)
	if err != nil {
		o.rejected.Add(1)
		o.log.DebugContext(ctx, "vote statement not kept as evidence", "error", err)
		return
	}
	var other *Observation
	if o.cuts != nil {
		other, err = o.conflictingCertificate(obs)
		if err != nil {
			o.failed.Add(1)
			o.log.ErrorContext(ctx, "checking indexed evidence: coverage is incomplete", "error", err)
		}
	}
	if o.journal.rolling != nil && other == nil {
		held, err := o.held(obs.Slot())
		if err != nil {
			if o.storeFailed(err) {
				return
			}
			o.failed.Add(1)
			o.log.ErrorContext(ctx, "reading evidence slot", "error", err)
			return
		}
		if held == nil {
			if len(o.pending) >= DefaultQueue {
				o.dropped.Add(1)
				return
			}
			o.pending[obs.Slot()] = obs
			return
		}
		if held.Paired() || held.First.Digest() == obs.S.Digest() {
			return
		}
		other = &Observation{Author: held.Author, Key: held.Key, Epoch: held.Epoch, Round: held.Round, S: held.First}
	}
	switch res, err := o.journal.recordWithCertificate(obs, other, true); {
	case err != nil:
		if o.storeFailed(err) {
			return
		}
		if err != ErrBudget { // the bare sentinel means the journal committed the refusal mark
			o.failed.Add(1)
		}
		o.log.ErrorContext(ctx, "evidence journal write failed: coverage is incomplete", "error", err, "budget", errors.Is(err, ErrBudget))
	case res == Paired:
		delete(o.pending, obs.Slot())
		o.kept.Add(1)
		o.log.WarnContext(ctx, "two different signed statements of one slot", "author", obs.Author, "epoch", obs.Epoch, "round", obs.Round)
	case res == Stored:
		o.kept.Add(1)
	}
}

// Stats are the observer's counters.
type Stats struct{ Kept, Rejected, Dropped, Failed, BudgetRefusals, Conflicts uint64 }

// Stats returns the counters.
func (o *Observer) Stats() Stats {
	refused := o.journal.BudgetRefusals()
	return Stats{Kept: o.kept.Load(), Rejected: o.rejected.Load(), Dropped: o.dropped.Load(),
		Failed: o.failed.Load() + refused - min(refused, o.initialRefusals.Load()), BudgetRefusals: refused, Conflicts: o.journal.Conflicts()}
}

// Gaps is the number of votes the observer knows it did not capture: queue overflow and failed journal writes.
func (o *Observer) Gaps() uint64 {
	if o == nil {
		return 0
	}
	return o.dropped.Load() + o.failed.Load() + o.journal.BudgetRefusals()
}

// Healthy is false once a gap exists; the export advertises it.
func (o *Observer) Healthy() bool { return o.Gaps() == 0 }

// LogStats logs the observer's counters every interval and once more when the context ends, so that an operator (and the live S4 exercise) can read
// from the root's log that no vote was lost: dropped and failed are the explicit coverage gaps, healthy says none exists.
func (o *Observer) LogStats(ctx context.Context, interval time.Duration) {
	if o == nil {
		return
	}
	var previous budgetSample
	if o.journal.rolling == nil {
		if used, err := o.journal.Used(); err == nil {
			previous = budgetSample{used: used, at: time.Now()}
		}
	}
	var warnedAt, shortAt time.Time
	emit := func() {
		logCtx := context.WithoutCancel(ctx)
		s := o.Stats()
		coverage := o.Coverage()
		o.log.InfoContext(logCtx, "evidence observer stats", "kept", s.Kept, "rejected", s.Rejected, "dropped", s.Dropped, "failed", s.Failed,
			"budgetRefusals", s.BudgetRefusals, "voteConflicts", s.Conflicts, "healthy", o.Healthy(),
			"oldestRound", coverage.OldestRound, "spanRounds", coverage.SpanRounds, "droppedRounds", coverage.DroppedRounds, "incomplete", coverage.Incomplete, "disabled", coverage.Disabled, "storeFailures", coverage.StoreFailures)
		if !coverage.Short {
			shortAt = time.Time{}
		} else if time.Since(shortAt) >= time.Minute {
			o.log.WarnContext(logCtx, "short vote evidence span", "oldestRound", coverage.OldestRound,
				"spanRounds", coverage.SpanRounds, "targetRounds", minimumSpan)
			shortAt = time.Now()
		}
		if o.journal.rolling != nil {
			return // the rolling journal is expected to fill its single-vote budget
		}
		used, err := o.journal.Used()
		if err != nil {
			o.log.WarnContext(logCtx, "evidence journal usage unavailable", "err", err)
			return
		}
		current := budgetSample{used: used, at: time.Now()}
		budget := o.journal.budget
		if used < budget-budget/5 {
			warnedAt = time.Time{}
		} else if warnedAt.IsZero() || current.at.Sub(warnedAt) >= time.Minute {
			o.warnBudget(logCtx, previous, current)
			warnedAt = current.at
		}
		previous = current
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			emit()
			return
		case <-t.C:
			emit()
		}
	}
}

type budgetSample struct {
	used uint64
	at   time.Time
}

func (o *Observer) warnBudget(ctx context.Context, previous, current budgetSample) {
	budget := o.journal.budget
	remaining := budget - min(current.used, budget)
	fields := []any{"usedBytes", current.used, "budgetBytes", budget, "remainingBytes", remaining}
	if remaining == 0 {
		fields = append(fields, "estimatedSecondsRemaining", float64(0))
	} else if elapsed := current.at.Sub(previous.at); !previous.at.IsZero() && elapsed > 0 && current.used > previous.used {
		fields = append(fields, "estimatedSecondsRemaining", elapsed.Seconds()*float64(remaining)/float64(current.used-previous.used))
	} else {
		fields = append(fields, "estimate", "unknown until usage grows between samples")
	}
	o.log.WarnContext(ctx, "evidence journal at or above 80% of its budget", fields...)
}
