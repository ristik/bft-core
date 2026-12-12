package archivewiring

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	libp2pnetwork "github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/archive"
	"github.com/unicitynetwork/bft-core/core/shardnode"
	"github.com/unicitynetwork/bft-core/evm/admission/progress"
)

func TestArchiveAuditBatchesVerifiedReadback(t *testing.T) {
	const records = 12
	ctx := t.Context()
	x := newTwoOfThree(t, records, [3]bool{true, true, true}, [3]bool{})
	require.NoError(t, x.worker.Advance(ctx, records))
	r := x.worker.replicaReader()
	// Retained holders can verify copies without becoming repair targets.
	r.retained, r.replicas = r.replicas, nil
	state := configuredprogress.ArchiveAuditProgress{End: records}
	measure := func(cache *ReadBackCache) (time.Duration, int64) {
		var exchanges atomic.Int64
		r.host = latencyHost{EvidenceHost: x.sender, rtt: 20 * time.Millisecond, exchanges: &exchanges}
		start := time.Now()
		checked, _, err := x.worker.auditRecords(ctx, r, cache, state)
		elapsed := time.Since(start)
		require.NoError(t, err)
		require.EqualValues(t, records, checked)
		return elapsed, exchanges.Load()
	}
	singleTime, singleCount := measure(nil)
	batchTime, batchCount := measure(new(ReadBackCache))
	// Each height needs two exact reads and can start one more before cancellation.
	// Each batch needs one chain read from each holder.
	require.GreaterOrEqual(t, singleCount, int64(records*replicaCopies))
	require.LessOrEqual(t, singleCount, int64(records*len(r.retained)))
	require.EqualValues(t, ((records+archiveAuditBatch-1)/archiveAuditBatch)*len(r.retained), batchCount)
	t.Logf("12 records at 20 ms RTT: single reads %s (%d exchanges), batches %s (%d exchanges)", singleTime, singleCount, batchTime, batchCount)
}

func TestArchiveAuditResumesDurableCursorAndAge(t *testing.T) {
	ctx := t.Context()
	x := newTwoOfThree(t, 7, [3]bool{true, true, true}, [3]bool{})
	require.NoError(t, x.worker.Advance(ctx, 4))
	f, err := x.f.store.LoadFrontier(ctx, x.f.context, x.f.limits)
	require.NoError(t, err)
	then := time.Unix(1000, 0)
	sweep, err := x.f.store.ReadArchiveAudit(f, then)
	require.NoError(t, err)
	require.NoError(t, x.f.store.SaveArchiveAudit(sweep, 2, then))
	require.NoError(t, x.f.store.Close())
	reopened, err := configuredprogress.OpenConfiguredV2(x.f.path, configuredprogress.Settings{Retain: 16})
	require.NoError(t, err)
	t.Cleanup(func() { _ = reopened.Close() })
	require.NoError(t, reopened.EnableJournal(ctx, x.f.context, x.f.limits))
	x.f.store = reopened
	x.enable(t, x.sender, []int{0, 1, 2}, testPolicyDigest)
	require.NoError(t, x.worker.Advance(ctx, 3))
	now := then.Add(18 * time.Second)
	f, err = reopened.LoadFrontier(ctx, x.f.context, x.f.limits)
	require.NoError(t, err)
	sweep, err = reopened.ReadArchiveAudit(f, now)
	require.NoError(t, err)
	require.EqualValues(t, 2, sweep.Through)
	require.EqualValues(t, 4, sweep.End, "new coverage does not move the end of a started sweep")
	status, err := archiveAuditStatus(ctx, reopened, f, x.f.context, x.f.limits, now)
	require.NoError(t, err)
	require.Equal(t, &ArchiveAuditStatus{OldestUncheckedHeight: 3, TrackingAgeSeconds: 18}, status)
	require.NoError(t, reopened.SaveArchiveAudit(sweep, 4, now))
	status, err = archiveAuditStatus(ctx, reopened, f, x.f.context, x.f.limits, now)
	require.NoError(t, err)
	age := uint64(18)
	require.Equal(t, &ArchiveAuditStatus{OldestUncheckedHeight: 1, OldestUncheckedAgeSeconds: &age, TrackingAgeSeconds: 18}, status)

	var log bytes.Buffer
	x.worker.Log = slog.New(slog.NewTextHandler(&log, nil))
	x.worker.runAudit(ctx, replicaReader{}) // log the durable state without reading more replicas
	require.Regexp(t, `oldestUncheckedHeight=1 oldestUncheckedAgeSeconds=[0-9]+ `, log.String())
}

type slowAuditReplica struct {
	shardnode.EvidenceHost
	id peer.ID
}

func (h slowAuditReplica) CreateStream(ctx context.Context, id peer.ID, protocol string) (libp2pnetwork.Stream, error) {
	if id == h.id {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return h.EvidenceHost.CreateStream(ctx, id, protocol)
}

func TestArchiveAuditOneRecordProgressesWithStalledAcknowledger(t *testing.T) {
	for _, tc := range []struct {
		name      string
		loseLocal bool
	}{{name: "local copy"}, {name: "recover local copy", loseLocal: true}} {
		t.Run(tc.name, func(t *testing.T) {
			x := newTwoOfThree(t, 1, [3]bool{true, true, true}, [3]bool{})
			require.NoError(t, x.worker.Advance(t.Context(), 1))
			anchor := x.anchor(t)
			slow, err := peer.Decode(anchor.Acks[0].Replica)
			require.NoError(t, err)
			r := x.worker.replicaReader()
			r.host = slowAuditReplica{EvidenceHost: x.sender, id: slow}
			if tc.loseLocal {
				forget(t, x.local, anchor.Subject)
			}
			ctx, cancel := context.WithTimeout(t.Context(), archiveAuditBudget)
			defer cancel()
			require.NoError(t, x.worker.audit(ctx, r, new(ReadBackCache)))
			status, err := x.worker.archiveAuditStatus(t.Context(), time.Now())
			require.NoError(t, err)
			require.NotNil(t, status.OldestUncheckedAgeSeconds, "the one-record sweep completed")
			_, err = x.local.GetExact(anchor.Subject, anchor.Acks[0].ManifestDigest)
			require.NoError(t, err)
		})
	}
}

func TestArchiveAuditAllowsSlowerHealthyReplicas(t *testing.T) {
	ctx := t.Context()
	x := newTwoOfThree(t, 1, [3]bool{true, true, true}, [3]bool{})
	require.NoError(t, x.worker.Advance(ctx, 1))
	anchor := x.anchor(t)
	r := x.worker.replicaReader()
	// An exact read takes two RTTs. Healthy replies arrive outside the ordinary pass budget.
	r.host = latencyHost{EvidenceHost: x.sender, rtt: 300 * time.Millisecond}
	forget(t, x.local, anchor.Subject)
	var log bytes.Buffer
	x.worker.Log = slog.New(slog.NewTextHandler(&log, nil))
	x.worker.runAudit(ctx, r)
	require.EqualValues(t, 1, x.worker.auditRetryHeight)
	require.Contains(t, log.String(), "context deadline exceeded")
	require.NotContains(t, log.String(), "frontier: record unavailable")
	status, err := x.worker.archiveAuditStatus(ctx, time.Now())
	require.NoError(t, err)
	require.Nil(t, status.OldestUncheckedAgeSeconds, "a timed-out read does not verify a copy")

	x.worker.runAudit(ctx, r)
	status, err = x.worker.archiveAuditStatus(ctx, time.Now())
	require.NoError(t, err)
	require.NotNil(t, status.OldestUncheckedAgeSeconds, "the dedicated retry verified both exact copies")
	_, err = x.local.GetExact(anchor.Subject, anchor.Acks[0].ManifestDigest)
	require.NoError(t, err, "the audit recovered the certified local copy")
}

func TestArchiveAuditRepairsMissingCopyWithStalledReplica(t *testing.T) {
	for _, tc := range []struct {
		name      string
		loseLocal bool
	}{{name: "local source"}, {name: "remote source", loseLocal: true}} {
		t.Run(tc.name, func(t *testing.T) {
			x := newTwoOfThree(t, 1, [3]bool{true, true, true}, [3]bool{})
			require.NoError(t, x.worker.Advance(t.Context(), 1))
			anchor := x.anchor(t)
			want := anchor.Acks[0].ManifestDigest
			forget(t, x.stores[1], anchor.Subject)
			_, err := x.stores[1].GetExact(anchor.Subject, want)
			require.ErrorIs(t, err, archive.ErrUnavailable)
			if tc.loseLocal {
				forget(t, x.local, anchor.Subject)
			}
			r := x.worker.replicaReader()
			r.host = slowAuditReplica{EvidenceHost: x.sender, id: x.peers[0]}
			ctx, cancel := context.WithTimeout(t.Context(), archiveAuditBudget)
			defer cancel()
			require.NoError(t, x.worker.audit(ctx, r, new(ReadBackCache)))
			status, err := x.worker.archiveAuditStatus(t.Context(), time.Now())
			require.NoError(t, err)
			require.NotNil(t, status.OldestUncheckedAgeSeconds, "the one-record sweep completed")
			_, err = x.stores[1].GetExact(anchor.Subject, want)
			require.NoError(t, err, "the responsive empty replica received the exact record")
			_, err = x.local.GetExact(anchor.Subject, want)
			require.NoError(t, err)
		})
	}
}

type interruptedAuditRepair struct {
	shardnode.EvidenceHost
	missing    peer.ID
	repair     chan struct{}
	operations atomic.Int64
}

func (h *interruptedAuditRepair) CreateStream(ctx context.Context, id peer.ID, protocol string) (libp2pnetwork.Stream, error) {
	if id == h.missing {
		if h.operations.Add(1) == 2 { // stall the first write after the missing read
			close(h.repair)
			<-ctx.Done()
			return nil, ctx.Err()
		}
	} else {
		select {
		case <-h.repair:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return h.EvidenceHost.CreateStream(ctx, id, protocol)
}

func TestArchiveAuditBackfillsAfterTwoReadsCancelRepair(t *testing.T) {
	x := newTwoOfThree(t, 1, [3]bool{true, true, true}, [3]bool{})
	require.NoError(t, x.worker.Advance(t.Context(), 1))
	anchor := x.anchor(t)
	forget(t, x.stores[2], anchor.Subject)
	r := x.worker.replicaReader()
	r.host = &interruptedAuditRepair{EvidenceHost: x.sender, missing: x.peers[2], repair: make(chan struct{})}
	ctx, cancel := context.WithTimeout(t.Context(), archiveAuditBudget)
	defer cancel()
	require.NoError(t, x.worker.audit(ctx, r, new(ReadBackCache)))
	status, err := x.worker.archiveAuditStatus(t.Context(), time.Now())
	require.NoError(t, err)
	require.NotNil(t, status.OldestUncheckedAgeSeconds, "the two reads completed the sweep")
	_, err = x.stores[2].GetExact(anchor.Subject, anchor.Acks[0].ManifestDigest)
	require.NoError(t, err, "the optional backfill retried the interrupted repair")
}

func TestArchiveAuditRetriesOldestWithoutPrefetch(t *testing.T) {
	x := newTwoOfThree(t, 3, [3]bool{true, true, true}, [3]bool{})
	require.NoError(t, x.worker.Advance(t.Context(), 3))
	r := x.worker.replicaReader()
	r.host = latencyHost{EvidenceHost: x.sender, rtt: 180 * time.Millisecond}
	run := func() error {
		ctx, cancel := context.WithTimeout(t.Context(), archiveAuditBudget)
		defer cancel()
		return x.worker.audit(ctx, r, new(ReadBackCache))
	}
	// A two-RTT read fits in the pass, but cannot finish once prefetch used its share.
	require.Error(t, run())
	require.EqualValues(t, 1, x.worker.auditRetryHeight)
	_ = run() // the next position may time out after the verified prefix
	status, err := x.worker.archiveAuditStatus(t.Context(), time.Now())
	require.NoError(t, err)
	require.EqualValues(t, 2, status.OldestUncheckedHeight, "the oldest position received the full pass budget")
}

func TestArchiveAuditDetectsSidecarAheadOfRestoredJournal(t *testing.T) {
	ctx := t.Context()
	x := newTwoOfThree(t, 4, [3]bool{true, true, true}, [3]bool{})
	require.NoError(t, x.worker.Advance(ctx, 2))
	stale, err := x.f.store.LoadFrontier(ctx, x.f.context, x.f.limits)
	require.NoError(t, err)
	backup, err := os.ReadFile(x.f.path)
	require.NoError(t, err)
	require.NoError(t, x.worker.Advance(ctx, 2))
	require.NoError(t, x.worker.audit(ctx, x.worker.replicaReader(), new(ReadBackCache)))
	status, err := archiveAuditStatus(ctx, x.f.store, stale, x.f.context, x.f.limits, time.Now())
	require.NoError(t, err, "a stale frontier read resolves on reload")
	require.NotNil(t, status.OldestUncheckedAgeSeconds)

	require.NoError(t, x.f.store.Close())
	require.NoError(t, os.WriteFile(x.f.path, backup, 0o600))
	reopened, err := configuredprogress.OpenConfiguredV2(x.f.path, configuredprogress.Settings{Retain: 16})
	require.NoError(t, err)
	t.Cleanup(func() { _ = reopened.Close() })
	require.NoError(t, reopened.EnableJournal(ctx, x.f.context, x.f.limits))
	x.f.store = reopened
	x.enable(t, x.sender, []int{0, 1, 2}, testPolicyDigest)
	require.ErrorIs(t, x.worker.audit(ctx, x.worker.replicaReader(), new(ReadBackCache)), configuredprogress.ErrArchiveAuditAhead)
	op, err := ReadOperatorStatus(ctx, reopened, x.f.context, x.f.limits, x.local, x.f.subject, x.peers, 0, nil, nil, nil)
	require.NoError(t, err)
	require.NotNil(t, op.ArchiveAudit)
	require.Contains(t, op.ArchiveAudit.Error, "sweep ends at 4, verified frontier is 2")
}

type waitingAuditHost struct {
	entered chan struct{}
	once    sync.Once
}

func (*waitingAuditHost) RegisterProtocolHandler(string, libp2pnetwork.StreamHandler) {}
func (h *waitingAuditHost) CreateStream(ctx context.Context, _ peer.ID, _ string) (libp2pnetwork.Stream, error) {
	h.once.Do(func() { close(h.entered) })
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestArchiveAuditBudgetLeavesAdvancePageFree(t *testing.T) {
	x := newTwoOfThree(t, 10, [3]bool{true, true, true}, [3]bool{})
	require.NoError(t, x.worker.Advance(t.Context(), 4))
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	host := &waitingAuditHost{entered: make(chan struct{})}
	pass := make(chan error, 1)
	go func() {
		pass <- x.worker.pass(ctx, func(r replicaReader) {
			r.host = host
			x.worker.runAudit(ctx, r)
		})
	}()
	select {
	case <-host.entered:
	case <-ctx.Done():
		t.Fatal("audit did not reach the replica")
	}
	require.EqualValues(t, 8, x.anchor(t).Height)
	x.worker.PageLockWait = 50 * time.Millisecond // shorter than the blocked audit
	require.NoError(t, x.worker.AdvancePage(ctx, 2))
	require.EqualValues(t, 10, x.anchor(t).Height)
	select {
	case err := <-pass:
		require.NoError(t, err)
	case <-time.After(2 * time.Second):
		t.Fatal("the audit passed its deadline")
	}
}
