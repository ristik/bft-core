package archivewiring

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	libp2pnetwork "github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/archive"
	"github.com/unicitynetwork/bft-core/core/archive/frontier"
	"github.com/unicitynetwork/bft-core/core/shardnode"
	"github.com/unicitynetwork/bft-core/evm/admission/progress"
)

// advanceFixture: n certified blocks, all retained locally and on both replicas, finalized through n.
func advanceFixture(t *testing.T, n int) (*wiringFixture, *FrontierWorker) {
	t.Helper()
	f := newWiringFixtureWithLimits(t, n, configuredprogress.JournalLimits{Candidates: 64, Observations: 128, Bytes: 32 << 20})
	local, err := archive.Open(t.TempDir())
	require.NoError(t, err)
	first, err := archive.Open(t.TempDir())
	require.NoError(t, err)
	second, err := archive.Open(t.TempDir())
	require.NoError(t, err)
	var top shardnode.BlockRef
	for i, entry := range f.entries {
		q, rec := f.record(t, i)
		for _, s := range []*archive.Store{local, first, second} {
			require.NoError(t, s.Put(q, rec))
		}
		if entry.Candidate.Number > top.Number {
			top = shardnode.BlockRef{Number: entry.Candidate.Number, Hash: entry.Candidate.Hash}
		}
	}
	peers := []peer.ID{"first", "second"}
	policy := frontier.Policy{Context: f.subject, Replicas: [2]string{peers[0].String(), peers[1].String()}, Binding: CertifiedBinding{Context: f.context, Subject: f.subject},
		Availability: fixtureAvailability{stores: map[string]*archive.Store{peers[0].String(): first, peers[1].String(): second}}}
	require.NoError(t, f.store.EnableFrontier(context.Background(), f.context, f.limits, policy))
	return f, &FrontierWorker{Journal: f.store, Context: f.context, Limits: f.limits, Archive: local, Subject: f.subject, Replicas: peers,
		Finalized: func(context.Context) (shardnode.BlockRef, error) { return top, nil }}
}

func anchorHeight(t *testing.T, f *wiringFixture) uint64 {
	t.Helper()
	image, err := f.store.LoadJournal(context.Background(), f.context, f.limits)
	require.NoError(t, err)
	if image.Frontier == nil || image.Frontier.Anchor == nil {
		return 0
	}
	return image.Frontier.Anchor.Height
}

func TestFrontierAdvance_CoversUpToMaxWhereAPassCoversFour(t *testing.T) {
	t.Parallel()
	f, w := advanceFixture(t, 12)
	require.NoError(t, w.Pass(context.Background()))
	require.EqualValues(t, passCoverage, anchorHeight(t, f), "a worker pass is unchanged")
	require.NoError(t, w.Advance(context.Background(), 6))
	require.EqualValues(t, passCoverage+6, anchorHeight(t, f), "Advance covers max blocks in one call")
	require.NoError(t, w.Advance(context.Background(), 64))
	require.EqualValues(t, 12, anchorHeight(t, f), "and stops at the last coverable block")
	require.NoError(t, w.Advance(context.Background(), 64), "nothing left to cover is not an error")
	require.ErrorIs(t, w.Advance(context.Background(), 0), ErrConfig)
}

// TestFrontierAdvance_IsSerializedWithTheWorkersPasses: the worker's passes and a catch-up's Advance run at once (#769 rev2 R2); neither
// sees the other's commit as a stale plan, and together they reach the top.
func TestFrontierAdvance_IsSerializedWithTheWorkersPasses(t *testing.T) {
	t.Parallel()
	f, w := advanceFixture(t, 24)
	var wg sync.WaitGroup
	errs := make(chan error, 64)
	wg.Add(2)
	go func() {
		defer wg.Done()
		for range 8 {
			errs <- w.Pass(context.Background())
		}
	}()
	go func() {
		defer wg.Done()
		for range 8 {
			errs <- w.Advance(context.Background(), 3)
		}
	}()
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
	require.EqualValues(t, 24, anchorHeight(t, f))
}

// bft-core#1481 review 4: the optional advance after a catch-up page covers at most the page's own count, even when the journal is busy
// (the worker's background pass raises four to sixteen there; a page of four must not).
func TestFrontierAdvance_APageIsNeverRaisedByAdaptiveSizing(t *testing.T) {
	t.Parallel()
	f, w := advanceFixture(t, 40) // 40 of 64 candidates: over the busy mark
	require.NoError(t, w.AdvancePage(context.Background(), passCoverage))
	require.EqualValues(t, passCoverage, anchorHeight(t, f), "a page of four covers four on a busy journal")
	require.NoError(t, w.Advance(context.Background(), passCoverage))
	require.EqualValues(t, 2*passCoverage, anchorHeight(t, f), "Advance with the worker's own count is not adaptive either")
	require.NoError(t, w.Pass(context.Background()))
	require.EqualValues(t, 2*passCoverage+busyPassCoverage, anchorHeight(t, f), "the background pass keeps its adaptive size")
}

// The page's advance waits for a worker that is advancing no longer than PageLockWait, and does not run for a call that has expired.
func TestFrontierAdvance_APageYieldsToABusyWorkerAndAnExpiredCall(t *testing.T) {
	t.Parallel()
	f, w := advanceFixture(t, 12)
	w.PageLockWait = 100 * time.Millisecond
	w.advancing.Lock()
	started := time.Now()
	require.ErrorIs(t, w.AdvancePage(context.Background(), 4), ErrFrontierBusy)
	require.Less(t, time.Since(started), time.Second, "a busy worker is waited for no longer than PageLockWait")
	// a worker that finishes within the wait is waited for
	go func() { time.Sleep(30 * time.Millisecond); w.advancing.Unlock() }()
	require.NoError(t, w.AdvancePage(context.Background(), 4))
	require.EqualValues(t, 4, anchorHeight(t, f), "the page's advance ran after the worker")
	w.advancing.Lock()
	// the mandatory advance waits for the lock but not past its call
	expired, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	started = time.Now()
	require.ErrorIs(t, w.Advance(expired, 4), context.DeadlineExceeded)
	require.Less(t, time.Since(started), 2*time.Second, "the lock wait observes the call's deadline")
	w.advancing.Unlock()
	canceled, stop := context.WithCancel(context.Background())
	stop()
	require.ErrorIs(t, w.AdvancePage(canceled, 4), context.Canceled)
	require.EqualValues(t, 4, anchorHeight(t, f), "nothing more was covered by a call that had no time")
	require.NoError(t, w.AdvancePage(context.Background(), 4))
	require.EqualValues(t, 8, anchorHeight(t, f))
}

type recordingHost struct {
	mu   sync.Mutex
	errs []error // the context error seen at each stream request
}

func (h *recordingHost) RegisterProtocolHandler(string, libp2pnetwork.StreamHandler) {}
func (h *recordingHost) CreateStream(ctx context.Context, _ peer.ID, _ string) (libp2pnetwork.Stream, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.errs = append(h.errs, ctx.Err())
	return nil, errors.New("no stream in this test")
}

// Read-backs obey the call: a single read made during an advance uses the advance's context, not the longer-lived one the installed
// policy was built with.
func TestReplicaAvailability_SingleReadsObeyTheAdvancesCall(t *testing.T) {
	t.Parallel()
	f, _ := advanceFixture(t, 2)
	q, rec := f.record(t, 0)
	digest, err := archive.ManifestDigest(q, rec)
	require.NoError(t, err)
	host := &recordingHost{}
	cache := &ReadBackCache{}
	v := ReplicaAvailability{Context: context.Background(), Host: host, Replicas: []peer.ID{"first"}, Limits: DefaultLimits(), ReadBacks: cache}
	call, cancel := context.WithCancel(context.Background())
	cancel()
	cache.begin(call)
	require.Error(t, v.VerifyAvailable(peer.ID("first").String(), q, digest))
	cache.clear()
	require.Error(t, v.VerifyAvailable(peer.ID("first").String(), q, digest))
	host.mu.Lock()
	defer host.mu.Unlock()
	require.NotEmpty(t, host.errs)
	require.Error(t, host.errs[0], "the read during the advance saw the call's cancellation")
	require.NoError(t, host.errs[len(host.errs)-1], "after the advance the installed context applies again")
}

// blockedHost never answers a stream until the request's context ends.
type blockedHost struct {
	mu    sync.Mutex
	calls int
}

func (h *blockedHost) RegisterProtocolHandler(string, libp2pnetwork.StreamHandler) {}
func (h *blockedHost) CreateStream(ctx context.Context, _ peer.ID, _ string) (libp2pnetwork.Stream, error) {
	h.mu.Lock()
	h.calls++
	h.mu.Unlock()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-time.After(30 * time.Second):
		return nil, errors.New("blocked replica never answered")
	}
}

// bft-core#1481 round 2, point 1: the call's context covers the whole advance, the check of the existing anchor's copies included. The replica
// policy is the installed one a node has (it was built with a context that is never canceled, and no test installs the call's context itself): an
// AdvancePage of a call with a short deadline over a replica that does not answer returns with the call, not after the transport's own deadline.
func TestFrontierAdvance_APagesCallCoversTheCheckOfTheExistingAnchor(t *testing.T) {
	t.Parallel()
	f, w := advanceFixture(t, 12)
	require.NoError(t, w.AdvancePage(context.Background(), 4))
	require.EqualValues(t, 4, anchorHeight(t, f), "an anchor exists")
	host := &blockedHost{}
	cache := &ReadBackCache{}
	names := []peer.ID{"first", "second"}
	policy := frontier.Policy{Context: f.subject, Replicas: [2]string{names[0].String(), names[1].String()}, Binding: CertifiedBinding{Context: f.context, Subject: f.subject},
		Availability: ReplicaAvailability{Context: context.WithoutCancel(context.Background()), Host: host, Replicas: names, Limits: DefaultLimits(), ReadBacks: cache}}
	require.NoError(t, f.store.EnableFrontier(context.Background(), f.context, f.limits, policy))
	w.ReadBacks = cache
	call, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	started := time.Now()
	err := w.AdvancePage(call, 4)
	require.Error(t, err)
	require.Less(t, time.Since(started), 5*time.Second, "the call's deadline ended the replica read (err %v)", err)
	host.mu.Lock()
	require.Positive(t, host.calls, "the check of the existing anchor did read the replicas")
	host.mu.Unlock()
	require.EqualValues(t, 4, anchorHeight(t, f))
}
