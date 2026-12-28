package shardnode

import (
	"context"
	"fmt"
	"sync"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

// Metrics is optional throughout this package: every method on it is
// nil-safe, and every call site in round.go/bftclient.go guards with
// `if m != nil`. A shard node run without --metrics still works identically;
// it just doesn't record anything.
type Metrics struct {
	roundsCertified   metric.Int64Counter
	repeatUCs         metric.Int64Counter
	staleUCs          metric.Int64Counter
	buildDuration     metric.Float64Histogram
	verifyDuration    metric.Float64Histogram
	quorumLatency     metric.Float64Histogram
	irDivergences     metric.Int64Counter
	recoveryStops     metric.Int64Counter
	pendingCatchUp    metric.Int64Gauge
	pendingCatchUpAge metric.Float64Gauge
	lastCertifiedAt   metric.Float64Gauge
	pauseStartAt      metric.Float64Gauge
	pauseEndAt        metric.Float64Gauge
	pauseDuration     metric.Float64Histogram
	outstandingAge    metric.Float64Gauge
	consecRepeats     metric.Int64Gauge
	requestBytes      metric.Int64Gauge
	noProgressAge     metric.Float64Gauge
	certMu            sync.Mutex
	previousCertAt    time.Time
	previousEpoch     uint64
}

// NewMetrics registers this package's instruments on meter. See
// docs/engine-api-adapter-plan.md C3.2 for what each one is for.
func NewMetrics(meter metric.Meter) (*Metrics, error) {
	m := &Metrics{}
	var err error

	if m.roundsCertified, err = meter.Int64Counter("shardnode.rounds.certified",
		metric.WithDescription("Rounds successfully certified (a UC arrived confirming what this node submitted)")); err != nil {
		return nil, fmt.Errorf("creating rounds.certified counter: %w", err)
	}
	if m.repeatUCs, err = meter.Int64Counter("shardnode.uc.repeat",
		metric.WithDescription("Repeat UCs received — each one is a round the root chain timed out waiting for quorum on")); err != nil {
		return nil, fmt.Errorf("creating uc.repeat counter: %w", err)
	}
	if m.staleUCs, err = meter.Int64Counter("shardnode.uc.stale",
		metric.WithDescription("Authentic certificates for rounds already passed — routine on a node subscribed to several root nodes, but a sharp rise means retransmission churn (#93)")); err != nil {
		return nil, fmt.Errorf("creating uc.stale counter: %w", err)
	}
	if m.buildDuration, err = meter.Float64Histogram("shardnode.build.duration",
		metric.WithDescription("Time from Build to Seal returning, leader rounds only"), metric.WithUnit("s"),
		metric.WithExplicitBucketBoundaries(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5)); err != nil {
		return nil, fmt.Errorf("creating build.duration histogram: %w", err)
	}
	if m.verifyDuration, err = meter.Float64Histogram("shardnode.verify.duration",
		metric.WithDescription("Time spent in Executor.Verify, every round including self-verify"), metric.WithUnit("s"),
		metric.WithExplicitBucketBoundaries(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5)); err != nil {
		return nil, fmt.Errorf("creating verify.duration histogram: %w", err)
	}
	if m.quorumLatency, err = meter.Float64Histogram("shardnode.quorum.latency",
		metric.WithDescription("Time from submitting a certification request to the confirming certificate arriving"), metric.WithUnit("s"),
		metric.WithExplicitBucketBoundaries(0.05, 0.1, 0.25, 0.5, 1, 2, 5, 10, 30)); err != nil {
		return nil, fmt.Errorf("creating quorum.latency histogram: %w", err)
	}
	if m.irDivergences, err = meter.Int64Counter("shardnode.ir.divergences",
		metric.WithDescription("Locally-detected InputRecord problems: a local ValidRequest mirror failure, or a reconcile that needed to run")); err != nil {
		return nil, fmt.Errorf("creating ir.divergences counter: %w", err)
	}
	if m.recoveryStops, err = meter.Int64Counter("shardnode.execution_recovery.stops",
		metric.WithDescription("Journal execution recovery entered an operator-visible stop state")); err != nil {
		return nil, fmt.Errorf("creating execution_recovery.stops counter: %w", err)
	}
	if m.pendingCatchUp, err = meter.Int64Gauge("shardnode.execution_recovery.pending_catch_up",
		metric.WithDescription("One while an authenticated certificate awaits peer catch-up before admission, zero otherwise")); err != nil {
		return nil, fmt.Errorf("creating execution_recovery.pending_catch_up gauge: %w", err)
	}
	if m.pendingCatchUpAge, err = meter.Float64Gauge("shardnode.execution_recovery.pending_catch_up_age",
		metric.WithDescription("Age in seconds of the continuous pending catch-up episode, across authenticated target changes"), metric.WithUnit("s")); err != nil {
		return nil, fmt.Errorf("creating execution_recovery.pending_catch_up_age gauge: %w", err)
	}
	if m.lastCertifiedAt, err = meter.Float64Gauge("shardnode.certification.last_timestamp",
		metric.WithDescription("Unix timestamp of the last successfully certified round"), metric.WithUnit("s")); err != nil {
		return nil, fmt.Errorf("creating certification.last_timestamp gauge: %w", err)
	}
	if m.pauseStartAt, err = meter.Float64Gauge("shardnode.certification.pause_start_timestamp",
		metric.WithDescription("Unix timestamp of the last certification in the old root epoch before an epoch transition"), metric.WithUnit("s")); err != nil {
		return nil, fmt.Errorf("creating certification.pause_start_timestamp gauge: %w", err)
	}
	if m.pauseEndAt, err = meter.Float64Gauge("shardnode.certification.pause_end_timestamp",
		metric.WithDescription("Unix timestamp of the first certification in the new root epoch"), metric.WithUnit("s")); err != nil {
		return nil, fmt.Errorf("creating certification.pause_end_timestamp gauge: %w", err)
	}
	if m.pauseDuration, err = meter.Float64Histogram("shardnode.certification.pause_duration",
		metric.WithDescription("Time between the last certified round in one root epoch and the first certified round in the next"), metric.WithUnit("s"),
		metric.WithExplicitBucketBoundaries(0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60, 300)); err != nil {
		return nil, fmt.Errorf("creating certification.pause_duration histogram: %w", err)
	}
	if m.outstandingAge, err = meter.Float64Gauge("shardnode.request.outstanding_age",
		metric.WithDescription("Seconds since the first submission of the pending certification request on the held certificate; zero when none is pending. In-memory: a restart resets it (#976)"), metric.WithUnit("s")); err != nil {
		return nil, fmt.Errorf("creating request.outstanding_age gauge: %w", err)
	}
	if m.consecRepeats, err = meter.Int64Gauge("shardnode.uc.consecutive_repeats",
		metric.WithDescription("Repeat certificates accepted since the last non-repeat one; reset by a restart (#976)")); err != nil {
		return nil, fmt.Errorf("creating uc.consecutive_repeats gauge: %w", err)
	}
	if m.requestBytes, err = meter.Int64Gauge("shardnode.request.size",
		metric.WithDescription("Size of the pending certification request, or of the latest one while the shard rebuilds after a repeat; zero otherwise"), metric.WithUnit("By")); err != nil {
		return nil, fmt.Errorf("creating request.size gauge: %w", err)
	}
	if m.noProgressAge, err = meter.Float64Gauge("shardnode.certification.no_progress_age",
		metric.WithDescription("Seconds since the last non-repeat certificate while work remains (a pending request or a repeat being rebuilt after); zero otherwise. Rebuilt attempts do not reset it; a restart does (#976)"), metric.WithUnit("s")); err != nil {
		return nil, fmt.Errorf("creating certification.no_progress_age gauge: %w", err)
	}
	return m, nil
}

func (m *Metrics) recordPending(ctx context.Context, d PendingDiagnostics) {
	if m == nil {
		return
	}
	m.outstandingAge.Record(ctx, d.OutstandingAge.Seconds())
	m.consecRepeats.Record(ctx, int64(d.ConsecutiveRepeats))
	m.requestBytes.Record(ctx, int64(d.RequestBytes))
	m.noProgressAge.Record(ctx, d.NoProgressAge.Seconds())
}

func (m *Metrics) recordRoundCertified(ctx context.Context, rootEpoch uint64) {
	if m == nil {
		return
	}
	m.roundsCertified.Add(ctx, 1)
	now := time.Now()
	m.lastCertifiedAt.Record(ctx, float64(now.UnixNano())/1e9)
	m.certMu.Lock()
	previousAt, previousEpoch := m.previousCertAt, m.previousEpoch
	m.previousCertAt, m.previousEpoch = now, rootEpoch
	m.certMu.Unlock()
	if !previousAt.IsZero() && rootEpoch > previousEpoch {
		start, end := float64(previousAt.UnixNano())/1e9, float64(now.UnixNano())/1e9
		m.pauseStartAt.Record(ctx, start)
		m.pauseEndAt.Record(ctx, end)
		m.pauseDuration.Record(ctx, now.Sub(previousAt).Seconds())
	}
}

func (m *Metrics) recordRepeatUC(ctx context.Context) {
	if m == nil {
		return
	}
	m.repeatUCs.Add(ctx, 1)
}

func (m *Metrics) recordStaleUC(ctx context.Context) {
	if m == nil {
		return
	}
	m.staleUCs.Add(ctx, 1)
}

func (m *Metrics) recordBuildDuration(ctx context.Context, d time.Duration) {
	if m == nil {
		return
	}
	m.buildDuration.Record(ctx, d.Seconds())
}

func (m *Metrics) recordVerifyDuration(ctx context.Context, d time.Duration, leader bool) {
	if m == nil {
		return
	}
	m.verifyDuration.Record(ctx, d.Seconds(), metric.WithAttributes(attribute.Bool("self_verify", leader)))
}

func (m *Metrics) recordQuorumLatency(ctx context.Context, d time.Duration) {
	if m == nil {
		return
	}
	m.quorumLatency.Record(ctx, d.Seconds())
}

func (m *Metrics) recordIRDivergence(ctx context.Context, reason string) {
	if m == nil {
		return
	}
	m.irDivergences.Add(ctx, 1, metric.WithAttributes(attribute.String("reason", reason)))
}

func (m *Metrics) recordRecoveryStop(ctx context.Context) {
	if m == nil {
		return
	}
	m.recoveryStops.Add(ctx, 1)
}

func (m *Metrics) recordPendingCatchUp(ctx context.Context, pending bool, age time.Duration) {
	if m == nil {
		return
	}
	if pending {
		m.pendingCatchUp.Record(ctx, 1)
		m.pendingCatchUpAge.Record(ctx, age.Seconds())
	} else {
		m.pendingCatchUp.Record(ctx, 0)
		m.pendingCatchUpAge.Record(ctx, 0)
	}
}
