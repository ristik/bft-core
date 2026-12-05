package archivewiring

import (
	"bytes"
	"context"
	"log/slog"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	libp2pnetwork "github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/evm/admission/progress"
)

func TestArchiveAuditBatchesVerifiedReadback(t *testing.T) {
	ctx := t.Context()
	x := newTwoOfThree(t, 12, [3]bool{true, true, true}, [3]bool{})
	require.NoError(t, x.worker.Advance(ctx, 12))
	r := x.worker.replicaReader()
	var exchanges atomic.Int64
	r.host = latencyHost{EvidenceHost: x.sender, rtt: 20 * time.Millisecond, exchanges: &exchanges}
	singleStart := time.Now()
	require.NoError(t, x.worker.audit(ctx, r, nil))
	singleTime, singleCount := time.Since(singleStart), exchanges.Swap(0)
	batchStart := time.Now()
	require.NoError(t, x.worker.audit(ctx, r, new(ReadBackCache)))
	batchTime, batchCount := time.Since(batchStart), exchanges.Load()
	require.EqualValues(t, 36, singleCount)
	require.EqualValues(t, 6, batchCount)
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
	status, err := archiveAuditStatus(reopened, f, now)
	require.NoError(t, err)
	require.Equal(t, &ArchiveAuditStatus{OldestUncheckedHeight: 3, TrackingAgeSeconds: 18}, status)
	require.NoError(t, reopened.SaveArchiveAudit(sweep, 4, now))
	status, err = archiveAuditStatus(reopened, f, now)
	require.NoError(t, err)
	age := uint64(18)
	require.Equal(t, &ArchiveAuditStatus{OldestUncheckedHeight: 1, OldestUncheckedAgeSeconds: &age, TrackingAgeSeconds: 18}, status)

	var log bytes.Buffer
	x.worker.Log = slog.New(slog.NewTextHandler(&log, nil))
	x.worker.runAudit(ctx, replicaReader{}) // log the durable state without reading more replicas
	require.Regexp(t, `oldestUncheckedHeight=1 oldestUncheckedAgeSeconds=[0-9]+ `, log.String())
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
