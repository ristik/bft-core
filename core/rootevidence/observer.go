package rootevidence

import (
	"context"
	"errors"
	"log/slog"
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
	initialRefusals uint64
	cuts            CertificateSource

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
	return &Observer{journal: j, tbs: tbs, log: log, queue: make(chan *abdrc.VoteMsg, queue), initialRefusals: j.BudgetRefusals()}
}

// Offer queues a vote for observation. A nil observer ignores it, so the tap can stay in the consensus path unconditionally.
func (o *Observer) Offer(v *abdrc.VoteMsg) {
	if o == nil || v == nil {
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
	var scan *certificateScan
	var tick <-chan time.Time
	if o.cuts != nil {
		timer := time.NewTicker(250 * time.Millisecond)
		defer timer.Stop()
		tick = timer.C
		scan = &certificateScan{backfill: true}
	}
	for {
		select {
		case <-ctx.Done():
			return
		case v := <-o.queue:
			o.process(ctx, v)
		case <-tick:
			if err := o.scanCertificates(ctx, scan); err != nil && ctx.Err() == nil {
				o.log.ErrorContext(ctx, "evidence certificate scan will retry", "error", err)
			}
		}
	}
}

func (o *Observer) process(ctx context.Context, v *abdrc.VoteMsg) {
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
	res, recordErr := o.journal.recordWithCertificate(obs, other, true)
	switch {
	case recordErr != nil:
		if recordErr != ErrBudget { // the bare sentinel means the journal committed the refusal mark
			o.failed.Add(1)
		}
		o.log.ErrorContext(ctx, "evidence journal write failed: coverage is incomplete", "error", recordErr, "budget", errors.Is(recordErr, ErrBudget))
	case res == Paired:
		o.kept.Add(1)
		o.log.WarnContext(ctx, "two different signed statements of one slot", "author", obs.Author, "epoch", obs.Epoch, "round", obs.Round)
	case res == Stored:
		o.kept.Add(1)
	}
	if o.cuts != nil && o.journal.compacting && other == nil && err == nil && recordErr == nil {
		if err := o.compactReceived(obs); err != nil {
			o.log.WarnContext(ctx, "evidence compaction deferred", "error", err)
		}
	}
}

// Stats are the observer's counters.
type Stats struct{ Kept, Rejected, Dropped, Failed, BudgetRefusals uint64 }

// Stats returns the counters.
func (o *Observer) Stats() Stats {
	refused := o.journal.BudgetRefusals()
	return Stats{Kept: o.kept.Load(), Rejected: o.rejected.Load(), Dropped: o.dropped.Load(),
		Failed: o.failed.Load() + refused - o.initialRefusals, BudgetRefusals: refused}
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
	if used, err := o.journal.Used(); err == nil {
		previous = budgetSample{used: used, at: time.Now()}
	}
	var warnedAt time.Time
	emit := func() {
		logCtx := context.WithoutCancel(ctx)
		s := o.Stats()
		used, err := o.journal.Used()
		o.log.InfoContext(logCtx, "evidence observer stats", "kept", s.Kept, "rejected", s.Rejected, "dropped", s.Dropped, "failed", s.Failed,
			"budgetRefusals", s.BudgetRefusals, "healthy", o.Healthy())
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
