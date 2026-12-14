package posreject

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/evm/pos/state"
	"github.com/unicitynetwork/bft-core/evm/pos/state/evmstatetest"
)

const fixture = "../state/testdata/publication.json"
const reservedAt = 100_000 // the fixture's reservation progress

// submissions records what the service offered to the other roots.
type submissions struct {
	mu   sync.Mutex
	got  []rctypes.PosControl
	fail error
}

func (s *submissions) submit(_ context.Context, c rctypes.PosControl, witness []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if sha256.Sum256(witness) != c.WitnessHash {
		return errors.New("the witness is not the committed one")
	}
	s.got = append(s.got, c)
	return s.fail
}

func (s *submissions) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.got)
}

type clock struct{ now atomic.Int64 }

func (c *clock) Now() time.Time      { return time.Unix(c.now.Load(), 0) }
func (c *clock) add(d time.Duration) { c.now.Add(int64(d / time.Second)) }

// realService is the builder over the real state of the contracts' fixture in a scenario, at a registry progress.
func realService(t *testing.T, scenario string, progress uint64) (*Service, *evmstatetest.Rejectable, *submissions, *clock, *atomic.Int32) {
	t.Helper()
	r := evmstatetest.LoadRejectable(t, fixture, scenario, progress)
	subs := &submissions{}
	clk := &clock{}
	var builds atomic.Int32
	svc, err := New(Config{
		Deployment: storage.PosDeployment{RootNetwork: 7, Deployment: assignment.Deployment{NetworkWord: r.Pins.NetworkWord, ChainID: [32]byte{31: 9},
			Custody: r.Pins.Custody}, Election: r.Pins.Election},
		Pins: r.Pins, Proofs: func([32]byte) evmstate.ProofSource { return r.Source }, Submit: subs.submit, Now: clk.Now,
		Build: func(ctx context.Context, src evmstate.ProofSource, pins evmstate.Pins, id [32]byte) ([]byte, storage.RejectFacts, error) {
			builds.Add(1)
			return evmstate.BuildRejectWitness(ctx, src, pins, id)
		},
	})
	require.NoError(t, err)
	return svc, r, subs, clk, &builds
}

func contextAt(r *evmstatetest.Rejectable, attempt uint64, blockHash byte) storage.RejectionContext {
	return storage.RejectionContext{Parent: storage.EVMParent{StateRoot: r.StateRoot, BlockHash: [32]byte{blockHash}}, Predecessor: [32]byte{0x77}, Attempt: attempt}
}

func prepare(s *Service, rc storage.RejectionContext) {
	s.Prepare(rc)
	s.Wait()
}

// A non-leader's builder discovers a due result without any operator: lost at once, or old enough. The control it hands out names the
// context's EVM state, root authority and next attempt, its witness proves the result due through the real authority, and it is offered to
// every root once.
func TestADueResultIsDiscoveredAndOfferedWithoutAnOperator(t *testing.T) {
	for _, c := range []struct {
		scenario string
		progress uint64
	}{{"lost", reservedAt}, {"reservedLost", reservedAt}, {"reserved", reservedAt + storage.ResultReservationLifetimeProgress}} {
		svc, r, subs, _, _ := realService(t, c.scenario, c.progress)
		rc := contextAt(r, 3, 0xb1)
		prepare(svc, rc)
		p, ok := svc.Ready(rc)
		require.True(t, ok, c.scenario)
		require.Equal(t, r.ResultID, p.ResultID)
		require.Equal(t, rctypes.OpRejectResult, p.Control.Op)
		require.Equal(t, rc.Parent.BlockHash, p.Control.Reject.EVMBlockHash)
		require.Equal(t, rc.Parent.StateRoot, p.Control.Reject.EVMStateRoot)
		require.Equal(t, rc.Predecessor, p.Control.Reject.PredecessorBodyID)
		require.EqualValues(t, 3, p.Control.Reject.Attempt, "the root's attempt, unlike the election's (%d)", r.ElectionAttempt)
		require.Zero(t, p.Control.OrderingRound, "a submitted control names no ordering position")
		f, err := evmstate.Authority{Pins: r.Pins}.VerifyReject(p.Witness, r.StateRoot, r.ResultID)
		require.NoError(t, err)
		require.True(t, storage.RejectDue(f))
		require.Equal(t, 1, subs.count(), "%s: offered to the other roots", c.scenario)
		_, ok = svc.Ready(contextAt(r, 3, 0xb2))
		require.False(t, ok, "only for exactly the context it was built for")
	}
}

// A result that is not due is not offered, and the context is not looked at again; a newer EVM state is a new context and is looked at.
func TestAResultThatIsNotDueIsNotOfferedAndIsLookedAtAgainOnlyAtANewState(t *testing.T) {
	svc, r, subs, _, builds := realService(t, "reserved", reservedAt+storage.ResultReservationLifetimeProgress-1)
	rc := contextAt(r, 0, 0xb1)
	prepare(svc, rc)
	_, ok := svc.Ready(rc)
	require.False(t, ok)
	require.Zero(t, subs.count())
	prepare(svc, rc)
	require.EqualValues(t, 1, builds.Load(), "the same context is not collected again")
	next := rc
	next.Parent.StateRoot[0] ^= 1 // another certified state: the builder looks again (the proof then fails here: not the world's root)
	prepare(svc, next)
	require.EqualValues(t, 2, builds.Load())
}

// Proofs that are unavailable are no verdict: nothing is cached and the same context is collected again at the next parent.
func TestUnavailableProofsAreRetried(t *testing.T) {
	r := evmstatetest.LoadRejectable(t, fixture, "lost", reservedAt)
	var opens atomic.Int32
	fail := atomic.Bool{}
	fail.Store(true)
	svc, err := New(Config{Pins: r.Pins, Proofs: func([32]byte) evmstate.ProofSource { return r.Source },
		Open: func(ctx context.Context, src evmstate.ProofSource, pins evmstate.Pins) ([32]byte, error) {
			opens.Add(1)
			if fail.Load() {
				return [32]byte{}, errors.New("node unavailable")
			}
			return evmstate.OpenResult(ctx, src, pins)
		}})
	require.NoError(t, err)
	rc := contextAt(r, 0, 0xb1)
	prepare(svc, rc)
	_, ok := svc.Ready(rc)
	require.False(t, ok)
	fail.Store(false)
	prepare(svc, rc)
	_, ok = svc.Ready(rc)
	require.True(t, ok, "collected once the source answers")
	require.EqualValues(t, 2, opens.Load())
}

func TestWitnessWarningsAreRateLimitedByResultAndClass(t *testing.T) {
	var logs bytes.Buffer
	clk := &clock{}
	id := [32]byte{1}
	var discoveryErr error
	buildErr := errors.New("RPC unavailable")
	svc, err := New(Config{Pins: evmstate.Pins{Election: [20]byte{1}}, Proofs: func([32]byte) evmstate.ProofSource { return nil },
		Log: slog.New(slog.NewTextHandler(&logs, nil)), Now: clk.Now,
		Open: func(context.Context, evmstate.ProofSource, evmstate.Pins) ([32]byte, error) { return id, discoveryErr },
		Build: func(context.Context, evmstate.ProofSource, evmstate.Pins, [32]byte) ([]byte, storage.RejectFacts, error) {
			return nil, storage.RejectFacts{}, buildErr
		},
	})
	require.NoError(t, err)
	rc := storage.RejectionContext{Parent: storage.EVMParent{BlockHash: [32]byte{1}}}
	warnCount := func() int { return strings.Count(logs.String(), "level=WARN") }
	prepare(svc, rc)
	prepare(svc, rc)
	require.Equal(t, 1, warnCount())
	require.Contains(t, logs.String(), fmt.Sprintf("result=%x class=collection", id))

	id = [32]byte{2}
	prepare(svc, rc)
	require.Equal(t, 2, warnCount(), "another result has its own warning budget")
	buildErr = errors.Join(evmstate.ErrBuild, context.DeadlineExceeded)
	prepare(svc, rc)
	prepare(svc, rc)
	require.Equal(t, 3, warnCount(), "a different class can be reported for the same result")
	require.Contains(t, logs.String(), fmt.Sprintf("result=%x class=timeout", id))
	clk.add(witnessWarningInterval)
	prepare(svc, rc)
	require.Equal(t, 4, warnCount(), "the timeout can be reported again after the interval")

	discoveryErr = errors.New("no state available")
	prepare(svc, rc)
	prepare(svc, rc)
	require.Equal(t, 5, warnCount())
	require.Contains(t, logs.String(), "result=unknown class=discovery")
	require.Empty(t, svc.Pending(), "failed collections never become a proposal")
}

// A quiet parent certifies no block hash: proofs are fetched at the block that certified the same state root earlier, and the control
// still names the parent's own zero hash. A quiet parent whose root was never seen with a block is not looked at.
func TestAQuietParentIsProvenAtTheBlockThatCertifiedItsRoot(t *testing.T) {
	r := evmstatetest.LoadRejectable(t, fixture, "lost", reservedAt)
	var fetchedAt [][32]byte
	var mu sync.Mutex
	svc, err := New(Config{Pins: r.Pins, Proofs: func(h [32]byte) evmstate.ProofSource {
		mu.Lock()
		fetchedAt = append(fetchedAt, h)
		mu.Unlock()
		return r.Source
	}})
	require.NoError(t, err)
	quiet := contextAt(r, 0, 0)
	prepare(svc, quiet)
	require.Empty(t, fetchedAt, "an unseen root: nothing to fetch at")
	prepare(svc, contextAt(r, 0, 0xb1))
	prepare(svc, quiet)
	p, ok := svc.Ready(quiet)
	require.True(t, ok)
	require.Equal(t, [32]byte{}, p.Control.Reject.EVMBlockHash, "the control names the quiet parent's zero hash")
	require.Equal(t, [][32]byte{{0xb1}, {0xb1}}, fetchedAt, "both fetched at the block that certified the root")
}

// A change of the root's attempt or authority is a new context: the rejection is built again for it. A restart is a new service that
// rediscovers everything from chain state.
func TestAnAttemptOrEpochChangeOrARestartBuildsAgain(t *testing.T) {
	svc, r, _, _, builds := realService(t, "lost", reservedAt)
	rc := contextAt(r, 0, 0xb1)
	prepare(svc, rc)
	later := rc
	later.Attempt = 1
	prepare(svc, later)
	p, ok := svc.Ready(later)
	require.True(t, ok)
	require.EqualValues(t, 1, p.Control.Reject.Attempt)
	epoch := rc
	epoch.Predecessor = [32]byte{0x78}
	prepare(svc, epoch)
	p, ok = svc.Ready(epoch)
	require.True(t, ok)
	require.Equal(t, [32]byte{0x78}, p.Control.Reject.PredecessorBodyID)
	require.EqualValues(t, 3, builds.Load())

	restarted, _, _, _, _ := realService(t, "lost", reservedAt)
	prepare(restarted, rc)
	_, ok = restarted.Ready(rc)
	require.True(t, ok, "nothing persisted, nothing lost")
}

// A submission is offered once per context; a queue entry that may have expired is offered again after Resubmit; a refused submission is
// retried the same way. A resolved result is never offered again, even at a new context.
func TestOffersAreDedupedRepeatedAfterExpiryAndEndWithTheResult(t *testing.T) {
	svc, r, subs, clk, _ := realService(t, "lost", reservedAt)
	subs.fail = errors.New("queue full")
	rc := contextAt(r, 0, 0xb1)
	prepare(svc, rc)
	prepare(svc, rc)
	require.Equal(t, 1, subs.count(), "not offered twice for one context")
	clk.add(Resubmit)
	prepare(svc, rc)
	require.Equal(t, 2, subs.count(), "offered again once the queue entry may have expired")

	svc.Resolved(r.ResultID)
	_, ok := svc.Ready(rc)
	require.False(t, ok)
	require.Empty(t, svc.Pending())
	clk.add(Resubmit)
	prepare(svc, contextAt(r, 0, 0xb2))
	_, ok = svc.Ready(contextAt(r, 0, 0xb2))
	require.False(t, ok, "a resolved result is not offered at a new context either")
	require.Equal(t, 2, subs.count())
}

// The work is bounded: at most MaxInflight collections run at once, and further contexts wait for a later parent.
func TestCollectionsInFlightAreBounded(t *testing.T) {
	r := evmstatetest.LoadRejectable(t, fixture, "lost", reservedAt)
	release := make(chan struct{})
	var running, peak atomic.Int32
	svc, err := New(Config{Pins: r.Pins, Proofs: func([32]byte) evmstate.ProofSource { return r.Source },
		Open: func(ctx context.Context, src evmstate.ProofSource, pins evmstate.Pins) ([32]byte, error) {
			n := running.Add(1)
			for p := peak.Load(); n > p && !peak.CompareAndSwap(p, n); p = peak.Load() {
			}
			<-release
			running.Add(-1)
			return evmstate.OpenResult(ctx, src, pins)
		}})
	require.NoError(t, err)
	for i := byte(1); i <= 5; i++ {
		svc.Prepare(contextAt(r, 0, i))
	}
	close(release)
	svc.Wait()
	require.LessOrEqual(t, peak.Load(), int32(MaxInflight))
}

func TestNewNeedsAProofSourceAndAPinnedElection(t *testing.T) {
	_, err := New(Config{})
	require.Error(t, err)
	_, err = New(Config{Proofs: func([32]byte) evmstate.ProofSource { return nil }})
	require.Error(t, err)
}

// A shard's certified EVM block reaches a validator's execution client seconds after the root certified it (ristik/bft-core#1606), so a
// read that starts in that window is early, not wrong. The builder waits for the block and collects the witness, instead of failing and
// losing the only context the next proposal can use.
func TestAWitnessIsCollectedOnceTheCertifiedBlockIsVisible(t *testing.T) {
	r := evmstatetest.LoadRejectable(t, fixture, "lost", reservedAt)
	var probes atomic.Int32
	var readsBeforeVisible atomic.Int32
	visible := func(ctx context.Context, block [32]byte) (bool, error) {
		return probes.Add(1) > 3, nil // the client serves it after ~a second
	}
	var askedAfter atomic.Bool
	svc, err := New(Config{
		Deployment: storage.PosDeployment{RootNetwork: 7, Deployment: assignment.Deployment{NetworkWord: r.Pins.NetworkWord, ChainID: [32]byte{31: 9},
			Custody: r.Pins.Custody}},
		Pins: r.Pins, Visible: visible, VisibilityBudget: 2 * time.Second,
		Proofs: func([32]byte) evmstate.ProofSource {
			if probes.Load() <= 3 {
				readsBeforeVisible.Add(1)
			}
			askedAfter.Store(true)
			return r.Source
		},
	})
	require.NoError(t, err)
	rc := contextAt(r, 3, 0xb1)
	prepare(svc, rc)
	require.Zero(t, readsBeforeVisible.Load(), "the witness is not read against a block the client cannot serve")
	p, ok := svc.Ready(rc)
	require.True(t, ok, "collected once the block became visible")
	require.Equal(t, r.ResultID, p.ResultID)
	f, err := evmstate.Authority{Pins: r.Pins}.VerifyReject(p.Witness, r.StateRoot, r.ResultID)
	require.NoError(t, err)
	require.True(t, storage.RejectDue(f))
	require.True(t, askedAfter.Load())
}

func TestRejectResultRetriesAProofAfterTheHeaderIsVisible(t *testing.T) {
	r := evmstatetest.LoadRejectable(t, fixture, "lost", reservedAt)
	rc := contextAt(r, 3, 0xb1)
	client, _ := evmstatetest.ProofRPC(t, r.Source, rc.Parent.BlockHash, func(attempt int32) bool { return attempt > 1 })
	service, err := New(Config{Pins: r.Pins, Proofs: RPCProofs(client), Visible: evmstate.RPCBlockVisibility(client),
		Deployment: storage.PosDeployment{RootNetwork: 7, Deployment: assignment.Deployment{NetworkWord: r.Pins.NetworkWord, ChainID: [32]byte{31: 9},
			Custody: r.Pins.Custody}}})
	require.NoError(t, err)
	prepare(service, rc)
	ready, ok := service.Ready(rc)
	require.True(t, ok, "one preparation must collect the witness at the same certified parent")
	require.Equal(t, rc.Parent.BlockHash, ready.Control.Reject.EVMBlockHash)
	facts, err := (evmstate.Authority{Pins: r.Pins}).VerifyReject(ready.Witness, r.StateRoot, r.ResultID)
	require.NoError(t, err)
	require.True(t, storage.RejectDue(facts))
}

// A block that never becomes visible within the budget is not a witness and not a verdict: nothing is cached, the wait is bounded, and the
// next parent collects its own witness.
func TestABlockThatNeverBecomesVisibleIsGivenUpAndRetriedAtALaterParent(t *testing.T) {
	r := evmstatetest.LoadRejectable(t, fixture, "lost", reservedAt)
	var probes atomic.Int32
	var visible atomic.Bool
	svc, err := New(Config{Pins: r.Pins, Proofs: func([32]byte) evmstate.ProofSource { return r.Source },
		Visible:          func(context.Context, [32]byte) (bool, error) { probes.Add(1); return visible.Load(), nil },
		VisibilityBudget: 400 * time.Millisecond})
	require.NoError(t, err)
	rc := contextAt(r, 3, 0xb1)
	start := time.Now()
	prepare(svc, rc)
	elapsed := time.Since(start)
	_, ok := svc.Ready(rc)
	require.False(t, ok)
	require.Less(t, elapsed, 3*time.Second, "the wait is the budget, not forever")
	require.GreaterOrEqual(t, probes.Load(), int32(2), "it asks again while it waits")
	require.Empty(t, svc.cache, "an unread block leaves no witness behind")

	visible.Store(true)
	next := rc
	next.Parent.BlockHash[0] ^= 1
	prepare(svc, next)
	_, ok = svc.Ready(next)
	require.True(t, ok, "the later parent collects its own witness")
}

// A wait is only useful for the parent the next proposal names, so waiving a wait must not touch the attempts that already own a proof slot.
func TestANewerParentSupersedesAWaitForAnOlderOne(t *testing.T) {
	r := evmstatetest.LoadRejectable(t, fixture, "lost", reservedAt)
	svc, err := New(Config{Pins: r.Pins, Proofs: func([32]byte) evmstate.ProofSource { return r.Source },
		Visible:          func(context.Context, [32]byte) (bool, error) { return false, nil },
		VisibilityBudget: time.Minute})
	require.NoError(t, err)
	var contexts []storage.RejectionContext
	for i := range MaxWaiting + 2 {
		rc := contextAt(r, uint64(i), byte(0xb0+i))
		contexts = append(contexts, rc)
		svc.Prepare(rc)
		svc.mu.Lock()
		waiting := svc.waitingLocked()
		svc.mu.Unlock()
		require.LessOrEqual(t, waiting, MaxWaiting, "after %d submissions", i+1)
	}
	newest := contexts[len(contexts)-1]
	svc.mu.Lock()
	_, waiting := svc.attempts[newest]
	live := len(svc.attempts)
	svc.mu.Unlock()
	require.True(t, waiting, "the newest context waits")
	require.LessOrEqual(t, live, MaxWaiting, "no attempt outlives the waiting cap")
	svc.stopWaiting(t)
}

// Evicting a waiter must leave an attempt that already owns a proof slot alone: its read is independent of the war on waiters.
func TestEvictionNeverCancelsAnAttemptThatOwnsAProofSlot(t *testing.T) {
	r := evmstatetest.LoadRejectable(t, fixture, "lost", reservedAt)
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	var proofs atomic.Int32
	svc, err := New(Config{Pins: r.Pins, Proofs: func([32]byte) evmstate.ProofSource { return r.Source },
		Visible:          func(_ context.Context, block [32]byte) (bool, error) { return block[0] == 0xa1, nil },
		VisibilityBudget: time.Minute,
		Build: func(ctx context.Context, src evmstate.ProofSource, pins evmstate.Pins, id [32]byte) ([]byte, storage.RejectFacts, error) {
			proofs.Add(1)
			started <- struct{}{}
			<-release
			return evmstate.BuildRejectWitness(ctx, src, pins, id)
		}})
	require.NoError(t, err)
	visible := contextAt(r, 1, 0xa1)
	svc.Prepare(visible) // this one's block is visible: it takes the proof slot and blocks inside the build
	<-started
	for i := range MaxWaiting + 2 {
		svc.Prepare(contextAt(r, uint64(i+2), byte(0xc0+i)))
	}
	svc.mu.Lock()
	active := 0
	for _, a := range svc.attempts {
		if a.proof {
			active++
		}
	}
	svc.mu.Unlock()
	require.Equal(t, 1, active, "the collecting attempt is still there after every eviction")
	require.EqualValues(t, 1, proofs.Load())
	close(release)
	svc.stopWaiting(t)
}

// A resubmitted context that replaced an evicted one must survive the evicted attempt's cleanup.
func TestAResubmittedContextSurvivesTheEvictedAttemptsCleanup(t *testing.T) {
	r := evmstatetest.LoadRejectable(t, fixture, "lost", reservedAt)
	var slow atomic.Bool
	svc, err := New(Config{Pins: r.Pins, Proofs: func([32]byte) evmstate.ProofSource { return r.Source },
		Visible: func(context.Context, [32]byte) (bool, error) {
			if slow.Load() {
				time.Sleep(300 * time.Millisecond) // the evicted attempt notices the cancellation late
			}
			return false, nil
		},
		VisibilityBudget: time.Minute})
	require.NoError(t, err)
	old := contextAt(r, 1, 0xa1)
	slow.Store(true)
	svc.Prepare(old)
	svc.mu.Lock()
	oldGen := svc.attempts[old].gen
	svc.mu.Unlock()
	slow.Store(false)
	for i := range MaxWaiting {
		svc.Prepare(contextAt(r, uint64(i+2), byte(0xc0+i)))
	}
	svc.Prepare(contextAt(r, 9, 0xd9)) // one more than the cap: the oldest (old) is evicted
	svc.mu.Lock()
	_, gone := svc.attempts[old]
	svc.mu.Unlock()
	require.False(t, gone, "premise: the oldest waiter was evicted")

	slow.Store(true)
	svc.Prepare(old) // resubmitted before the evicted attempt's goroutine has finished
	svc.mu.Lock()
	firstGen := svc.attempts[old].gen
	svc.mu.Unlock()
	require.Greater(t, firstGen, oldGen, "the resubmitted context is a new attempt")
	time.Sleep(600 * time.Millisecond) // the evicted attempt has now run its cleanup
	svc.mu.Lock()
	kept, ok := svc.attempts[old]
	svc.mu.Unlock()
	require.True(t, ok, "the evicted attempt's cleanup left the replacement alone")
	require.Equal(t, firstGen, kept.gen, "and it is still the resubmitted attempt, not a half-deleted one")
	slow.Store(false)
	svc.stopWaiting(t)
}

// stopWaiting ends the test without waiting out a visibility budget.
func (s *Service) stopWaiting(t *testing.T) {
	t.Helper()
	s.mu.Lock()
	for _, a := range s.attempts {
		a.cancel()
	}
	s.mu.Unlock()
	s.Wait()
}

// A context that stopped waiting leaves nothing behind: when A expires, B waits, and A retries, the next eviction must take the oldest live
// waiter (B), not the retry of A whose stale entry used to be evicted ahead of it.
func TestAnExpiredContextsRetryIsNotEvictedAheadOfOlderWaiters(t *testing.T) {
	r := evmstatetest.LoadRejectable(t, fixture, "lost", reservedAt)
	svc, err := New(Config{Pins: r.Pins, Proofs: func([32]byte) evmstate.ProofSource { return r.Source },
		Visible:          func(context.Context, [32]byte) (bool, error) { return false, nil },
		VisibilityBudget: 500 * time.Millisecond})
	require.NoError(t, err)
	a := contextAt(r, 1, 0xa1)
	svc.Prepare(a)
	require.Eventually(t, func() bool { // A's wait runs out on its own
		svc.mu.Lock()
		defer svc.mu.Unlock()
		_, waiting := svc.attempts[a]
		return !waiting
	}, 3*time.Second, 20*time.Millisecond, "premise: A stopped waiting")

	b := contextAt(r, 2, 0xb2)
	svc.Prepare(b)
	svc.Prepare(a) // A retries: its generation is now newer than B's
	for i := range MaxWaiting - 2 {
		svc.Prepare(contextAt(r, uint64(i+3), byte(0xc0+i)))
	}
	svc.mu.Lock()
	genA, okA := svc.attempts[a]
	_, okB := svc.attempts[b]
	waiting := svc.waitingLocked()
	svc.mu.Unlock()
	require.True(t, okA && okB, "both waiters are live before the cap is reached")
	require.Less(t, genA.gen, uint64(4), "the retry took a newer generation than B's")
	require.Equal(t, MaxWaiting, waiting)

	svc.Prepare(contextAt(r, 9, 0xd9)) // one more than the cap: the oldest live waiter goes
	svc.mu.Lock()
	_, keptA := svc.attempts[a]
	_, keptB := svc.attempts[b]
	svc.mu.Unlock()
	require.True(t, keptA, "the retried context stays")
	require.False(t, keptB, "the older waiter is the one evicted")
	svc.stopWaiting(t)
}

// Ordinary unsaturated operation leaves nothing behind: every completed context is removed, and repeating it does not accumulate state.
func TestCompletedContextsLeaveNothingBehindBelowTheCap(t *testing.T) {
	r := evmstatetest.LoadRejectable(t, fixture, "lost", reservedAt)
	svc, err := New(Config{Pins: r.Pins, Proofs: func([32]byte) evmstate.ProofSource { return r.Source },
		Visible: func(context.Context, [32]byte) (bool, error) { return true, nil }})
	require.NoError(t, err)
	for i := range MaxWaiting * 3 {
		rc := contextAt(r, uint64(i+1), byte(0xa0+i))
		svc.Prepare(rc)
		svc.Wait()
		svc.mu.Lock()
		live, waiting, collecting := len(svc.attempts), svc.waitingLocked(), svc.collecting
		svc.mu.Unlock()
		require.Zero(t, live, "after completion %d", i)
		require.Zero(t, waiting)
		require.Zero(t, collecting)
	}
}
