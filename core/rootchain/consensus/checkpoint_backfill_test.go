package consensus

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"

	q3format "github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	basetypes "github.com/unicitynetwork/bft-go-base/types"
)

// observeEVMShard designates the cluster's EVM shard on every root, the way the validator registry's coordinator does at startup: from then
// on every commit derives that shard's certified observation into the store's durable queue, which is what a follower's backfill replays and
// what the export of a range serves.
func observeEVMShard(t *testing.T, c *rulesCluster, roots ...*rulesRoot) basetypes.PartitionShardID {
	t.Helper()
	var key basetypes.PartitionShardID
	for _, r := range roots {
		confs, err := r.orch.ShardConfigs(r.cm.blockStore().CommittedRound())
		require.NoError(t, err)
		require.Len(t, confs, 1, "the harness chain has one shard")
		for k := range confs {
			key = k
			r.cm.blockStore().SetObservedShard(k)
		}
	}
	return key
}

// suffixClusterSource is a peer root's replay export, the object POST /api/v1/checkpoint/observations answers with. It tries every root of the
// cluster, as an operator lists the roots of the chain, and refuses to answer for a range the root it asks has not committed.
type suffixClusterSource struct {
	roots []*rulesRoot
	fail  error
}

func (s suffixClusterSource) Name() string { return "cluster" }

func (s suffixClusterSource) SuffixObservations(_ context.Context, fromEpoch, fromRound, toEpoch, toRound uint64) (storage.ReplayInputs, error) {
	if s.fail != nil {
		return storage.ReplayInputs{}, s.fail
	}
	var lastErr error
	for _, r := range s.roots {
		set, err := r.cm.CheckpointObservations(fromEpoch, fromRound, toEpoch, toRound)
		if err == nil {
			return set, nil
		}
		lastErr = err
	}
	return storage.ReplayInputs{}, lastErr
}

// flakySource refuses while fail is set and answers as the cluster export otherwise: a root that has not committed the range yet, or a source
// that is briefly unreachable, must not cost the observer the rounds of that jump.
type flakySource struct {
	suffixClusterSource
	fail atomic.Bool

	mu    sync.Mutex
	asked []suffixRange
}

func (s *flakySource) SuffixObservations(ctx context.Context, fromEpoch, fromRound, toEpoch, toRound uint64) (storage.ReplayInputs, error) {
	s.mu.Lock()
	s.asked = append(s.asked, suffixRange{fromEpoch: fromEpoch, from: fromRound, toEpoch: toEpoch, to: toRound})
	s.mu.Unlock()
	if s.fail.Load() {
		return storage.ReplayInputs{}, fmt.Errorf("%w: the source is not answering", storage.ErrObservationHistory)
	}
	return s.suffixClusterSource.SuffixObservations(ctx, fromEpoch, fromRound, toEpoch, toRound)
}

// asks is the ranges the source was asked for, oldest first.
func (s *flakySource) asks() []suffixRange {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]suffixRange(nil), s.asked...)
}

// drainObservations consumes the follower's queue as the validator registry's coordinator does: in commit order, acknowledging each entry.
// Without it nothing advances the observer's cursor, and the reconstruction of a jump could never be called consumed.
func drainObservations(t *testing.T, cm *ConsensusManager) func() {
	t.Helper()
	stop, _ := drainObservationsRecording(t, cm)
	return stop
}

// drainObservationsRecording is drainObservations that also keeps the acknowledged positions in order: the observer's history is only whole if
// it consumed every round of the chain it claims to have seen, and a run of acknowledgements with a hole in it is exactly the false history the
// duty gate must not accept.
func drainObservationsRecording(t *testing.T, cm *ConsensusManager) (stop func(), acks func() []storage.ObservationID) {
	t.Helper()
	stopCh := make(chan struct{})
	done := make(chan struct{})
	var mu sync.Mutex
	var seen []storage.ObservationID
	go func() {
		defer close(done)
		for {
			select {
			case <-stopCh:
				return
			default:
			}
			pending, _, err := cm.blockStore().PendingObservations(64)
			if err != nil || len(pending) == 0 {
				time.Sleep(10 * time.Millisecond)
				continue
			}
			for _, o := range pending {
				if err := cm.blockStore().AckObservation(o.ID(), [32]byte{0x01}); err != nil {
					break
				}
				mu.Lock()
				seen = append(seen, o.ID())
				mu.Unlock()
			}
		}
	}()
	return func() { close(stopCh); <-done }, func() []storage.ObservationID {
		mu.Lock()
		defer mu.Unlock()
		return append([]storage.ObservationID(nil), seen...)
	}
}

// backfillRun is the fixture a backfill test needs: a chain committing on the observed EVM shard, a boundary imported into a follower, and a
// filter that can cut the follower off from its peers' state.
type backfillRun struct {
	cluster   *rulesCluster
	follower  *rulesRoot
	key       basetypes.PartitionShardID
	blocked   *atomic.Bool
	signed    *atomic.Bool
	h         uint64
	stopDrain func()
}

// openBackfillFollower imports a boundary into a checkpoint follower of the running cluster, cuts it off from its peers and starts it.
func openBackfillFollower(t *testing.T, c *rulesCluster, observed basetypes.PartitionShardID) *backfillRun {
	t.Helper()
	run, _ := openBackfillFollowerRecording(t, c, observed)
	return run
}

// openBackfillFollowerRecording is openBackfillFollower that also reports the positions the follower's observer acknowledged, in order: what the
// observer consumed is part of the claim a closed gap makes, so a test has to be able to read it.
func openBackfillFollowerRecording(t *testing.T, c *rulesCluster, observed basetypes.PartitionShardID) (*backfillRun, func() []storage.ObservationID) {
	t.Helper()
	reference := c.roots[0]
	c.run()
	require.True(t, c.commits(1, 4, 30*time.Second), "the chain commits its first ordinary blocks from its genesis base")
	require.NoError(t, c.handoff(c.plan(nil)))
	c.all(30*time.Second, "the incumbents installed the executed handoff", func(r *rulesRoot) bool { return r.cm.InstalledRootEpoch() == 2 })
	bundle, ok, err := reference.rt.StagedBundle(2)
	require.NoError(t, err)
	require.True(t, ok)
	entry, err := reference.cm.utbStore.Entry(2)
	require.NoError(t, err)
	entryID, err := entry.EntryID()
	require.NoError(t, err)
	follower := c.openFollowOnlyRoot(t, reference, bundle, entryID)
	// The imported home is the follower's own store: the observed shard is designated on it as the registry's coordinator would.
	follower.cm.blockStore().SetObservedShard(observed)
	_, start := follower.cm.blockStore().CommittedPosition()

	var blocked, signed atomic.Bool
	id := follower.node.PeerConf.ID
	c.net.filter = func(from, to peer.ID, msg any) bool {
		if from == id {
			switch msg.(type) {
			case *abdrc.ProposalMsg, *abdrc.VoteMsg, *abdrc.TimeoutMsg, *abdrc.HandoffApprovalMsg, *abdrc.HandoffAbortApprovalMsg:
				signed.Store(true)
			}
		}
		if blocked.Load() && to == id {
			if _, ok := msg.(*abdrc.StateMsg); ok {
				return true
			}
		}
		return false
	}
	c.runRoot(follower)
	stopDrain, acks := drainObservationsRecording(t, follower.cm)
	t.Cleanup(func() { stopDrain(); follower.stop() })
	return &backfillRun{cluster: c, follower: follower, key: observed, blocked: &blocked, signed: &signed, h: start, stopDrain: stopDrain}, acks
}

// letTheChainRunPast cuts the follower off from its peers, lets the reference commit past its position, and releases it: the next state the
// follower sees is a head a whole run of committed blocks ahead, which is the jump every duty gap starts from.
func (r *backfillRun) letTheChainRunPast(t *testing.T, rounds uint64) {
	t.Helper()
	r.blocked.Store(true)
	reference := r.cluster.roots[0]
	require.Eventually(t, func() bool {
		_, round := reference.cm.blockStore().CommittedPosition()
		return round >= r.h+rounds
	}, 30*time.Second, 10*time.Millisecond, "the chain commits %d rounds past the follower's position", rounds)
	r.blocked.Store(false)
}

// holdTheHead cuts the follower off again once it has installed (and reconstructed) the head it was carried to, so the range it has to
// consume stops growing: a chain that keeps committing would keep jumping the follower past the rounds it is still consuming.
func (r *backfillRun) holdTheHead(t *testing.T) {
	t.Helper()
	require.Eventually(t, func() bool {
		st := r.follower.cm.CheckpointStatus()
		return st.Backfill != nil && st.Backfill.Replayed > st.Backfill.From
	}, 30*time.Second, 20*time.Millisecond, "the follower installed a head it reconstructed the rounds to")
	r.blocked.Store(true)
}

// A follower that is cut off, falls behind and is then handed a peer's head has to reconstruct the rounds that head carried it over: the
// observer's history for them is proved round by round, staged in commit order and consumed, and the store reports the gap closed. Nothing
// the follower signs is involved: it is, and stays, a follower.
func TestCheckpointFollowerBackfillsTheRoundsAJumpSkipped(t *testing.T) {
	c := newGenesisRulesClusterOf(t, q3format.Q3ConfigCheckpointConsent)
	observed := observeEVMShard(t, c, c.roots...)
	run := openBackfillFollower(t, c, observed)
	run.follower.cm.SetSuffixSources(suffixClusterSource{roots: c.roots[1:]})

	run.letTheChainRunPast(t, 8)
	run.holdTheHead(t)

	require.Eventually(t, func() bool {
		st := run.follower.cm.CheckpointStatus()
		return st.Backfill != nil && st.Backfill.Complete() && st.Backfill.To > run.h+1
	}, 60*time.Second, 20*time.Millisecond, "the follower reconstructs the rounds the jump passed over")

	st := run.follower.cm.CheckpointStatus()
	require.Less(t, st.ContiguousRound, st.Round, "the head was installed over rounds the follower did not execute")
	require.GreaterOrEqual(t, st.RecoveryJumps, uint64(1))
	require.Equal(t, run.h, st.ContiguousRound, "the contiguous round still stops at the jump")
	require.Equal(t, "complete", st.Backfill.State)
	require.Equal(t, uint64(run.h+1), st.Backfill.From, "the range starts at the round after the last block the follower executed")
	require.LessOrEqual(t, st.Backfill.To, st.Round, "it ends at the last head a jump installed, at or below where the follower now stands")
	require.Equal(t, st.Backfill.To, st.Backfill.Replayed)
	require.Equal(t, st.Backfill.To, st.Backfill.Consumed, "every reconstructed round was consumed in order")
	require.Empty(t, st.BackfillAttempt)

	// The observer really saw every round: the queue retains one observation per committed round of the reconstructed range, each with its
	// shard certificate, so the history the duty needs is whole rather than merely counted.
	history, err := run.follower.cm.blockStore().ObservationHistory(1, st.Backfill.From, st.Epoch, st.Backfill.To, storage.MaxReplayInputs)
	require.NoError(t, err)
	require.EqualValues(t, st.Backfill.To-st.Backfill.From+1, len(history))
	for i, o := range history {
		require.EqualValues(t, st.Backfill.From+uint64(i), o.RootRound)
		require.NotNil(t, o.Proof, "round %d of the reconstructed range carries its certificate", o.RootRound)
	}
	require.False(t, run.signed.Load(), "a checkpoint follower signs no consensus message")
}

// An attempt that fails does not cost the observer the rounds it owed: the record stays where it was, so the next jump's reconstruction starts
// at the round after the last one accounted for and covers the failed range again, and the gap closes once a source answers.
func TestCheckpointFollowerRetriesTheRoundsAFailedAttemptOwed(t *testing.T) {
	c := newGenesisRulesClusterOf(t, q3format.Q3ConfigCheckpointConsent)
	observed := observeEVMShard(t, c, c.roots...)
	run := openBackfillFollower(t, c, observed)
	source := &flakySource{suffixClusterSource: suffixClusterSource{roots: c.roots[1:]}}
	run.follower.cm.SetSuffixSources(source)

	run.letTheChainRunPast(t, 8)
	run.holdTheHead(t)
	require.Eventually(t, func() bool {
		st := run.follower.cm.CheckpointStatus()
		return st.Backfill != nil && st.Backfill.Complete()
	}, 60*time.Second, 20*time.Millisecond, "the first reconstruction reaches the head it was carried to")
	first := run.follower.cm.CheckpointStatus().Backfill.To

	// The next jump's reconstruction fails: the follower still installs the head, and the range it owes stays reported.
	source.fail.Store(true)
	run.letTheChainRunPast(t, 4)
	require.Eventually(t, func() bool {
		st := run.follower.cm.CheckpointStatus()
		return st.BackfillAttempt != "" && st.Backfill != nil && st.Backfill.To > first
	}, 60*time.Second, 20*time.Millisecond, "the failed attempt is reported and the head is installed anyway")
	failed := run.follower.cm.CheckpointStatus()
	require.Equal(t, "replayed", failed.Backfill.State, "what was reconstructed is still accounted for")
	require.EqualValues(t, first, failed.Backfill.Replayed, "the failed range is not claimed")

	// The source answers again: the next jump retries from the round after the last one accounted for, so the rounds the failure left behind
	// are reconstructed too, and the gap closes.
	source.fail.Store(false)
	run.letTheChainRunPast(t, 3)
	require.Eventually(t, func() bool {
		st := run.follower.cm.CheckpointStatus()
		return st.Backfill != nil && st.Backfill.Replayed > failed.Backfill.Replayed
	}, 60*time.Second, 20*time.Millisecond, "the retry reconstructs the range the failed attempt owed")
	// The chain keeps jumping the follower faster than the observer consumes, so the range is held once the retry staged it: what is left to
	// prove is that the rounds the failure owed were reconstructed and consumed, not that the chain stops.
	run.holdTheHead(t)
	require.Eventually(t, func() bool {
		st := run.follower.cm.CheckpointStatus()
		return st.Backfill != nil && st.Backfill.Complete()
	}, 60*time.Second, 20*time.Millisecond, "the range the failed attempt owed is reconstructed and consumed")
	st := run.follower.cm.CheckpointStatus()
	require.Empty(t, st.BackfillAttempt)
	require.Equal(t, run.h+1, st.Backfill.From, "the reconstruction still starts at the first unexecuted round")
	// The rounds the failed attempt owed were answered from certificates on the retry, and the record no longer stops below them: the range
	// the follower owes is the whole gap again, reconstructed to the head the last jump installed.
	require.Equal(t, run.h+1, st.Backfill.From, "the reconstruction still starts at the first unexecuted round")
	require.GreaterOrEqual(t, st.Backfill.To, failed.Backfill.To, "the record reached the head the failed attempt installed")
	require.EqualValues(t, st.Backfill.To, st.Backfill.Replayed)

	// The rounds the retry covered were kept, including those the observer consumed while no source answered for them: a record that claims
	// them is only honest if the store holds them.
	history, err := run.follower.cm.blockStore().ObservationHistory(1, st.Backfill.From, st.Epoch, st.Backfill.To, storage.MaxReplayInputs)
	require.NoError(t, err)
	require.NotEmpty(t, history)
	require.EqualValues(t, st.Backfill.To-st.Backfill.From+1, len(history),
		"every round of the reconstructed range is retained, from the first unexecuted round to the head")
	for i := 1; i < len(history); i++ {
		require.EqualValues(t, history[i-1].RootRound+1, history[i].RootRound,
			"the reconstructed rounds come in commit order without a hole: %d then %d", history[i-1].RootRound, history[i].RootRound)
	}
	require.False(t, run.signed.Load())
}

// A first attempt that fails leaves no record at all: the rounds the jump passed over are owed on every install that follows, whether a jump
// or a head one round above the last install hands them over, and the source that comes back reconstructs the whole gap from its start.
func TestCheckpointFollowerRetriesAGapNoAttemptCouldReconstruct(t *testing.T) {
	c := newGenesisRulesClusterOf(t, q3format.Q3ConfigCheckpointConsent)
	observed := observeEVMShard(t, c, c.roots...)
	run := openBackfillFollower(t, c, observed)
	source := &flakySource{suffixClusterSource: suffixClusterSource{roots: c.roots[1:]}}
	source.fail.Store(true)
	run.follower.cm.SetSuffixSources(source)

	run.letTheChainRunPast(t, 8)
	require.Eventually(t, func() bool {
		st := run.follower.cm.CheckpointStatus()
		return st.BackfillAttempt != "" && st.Backfill != nil && st.Backfill.To > run.h+1
	}, 60*time.Second, 20*time.Millisecond, "the first attempt fails and the head is installed anyway")
	gapFrom := run.follower.cm.CheckpointStatus().Backfill.From
	require.Equal(t, run.h+1, gapFrom, "the gap starts at the round after the last block the follower executed")
	require.Zero(t, run.follower.cm.CheckpointStatus().Backfill.Replayed, "a failed first attempt records nothing")

	// The chain keeps committing and the follower keeps installing heads above a gap nothing has reconstructed.
	require.Eventually(t, func() bool {
		st := run.follower.cm.CheckpointStatus()
		return st.RecoveryJumps >= 2 && st.Backfill.State == "pending"
	}, 60*time.Second, 20*time.Millisecond, "the follower installs more heads while the gap is unreconstructed")

	// The source answers again: the next install retries the range from the gap's own start, not from the round it just installed.
	source.fail.Store(false)
	require.Eventually(t, func() bool {
		st := run.follower.cm.CheckpointStatus()
		return st.Backfill != nil && st.Backfill.Replayed > 0 && st.Backfill.From == gapFrom
	}, 90*time.Second, 20*time.Millisecond, "the retry reconstructs the gap from its first unexecuted round")
	run.holdTheHead(t)
	require.Eventually(t, func() bool {
		st := run.follower.cm.CheckpointStatus()
		return st.Backfill != nil && st.Backfill.Complete()
	}, 60*time.Second, 20*time.Millisecond, "the reconstructed gap is consumed")
	closed := run.follower.cm.CheckpointStatus()
	require.Equal(t, gapFrom, closed.Backfill.From, "the reconstruction starts at the gap's first unexecuted round")
	require.EqualValues(t, closed.Backfill.To, closed.Backfill.Replayed, "every owed round was reconstructed")
	require.Empty(t, closed.BackfillAttempt, "the reason the first attempt failed is gone once one succeeded")
	require.False(t, run.signed.Load(), "a checkpoint follower signs no consensus message")
}

// A source serves a bounded set - the replay's own bound, storage.MaxReplayInputs - so a gap deeper than one set is reconstructed in chunks, each
// staged in order with the record advanced to its end. Without that, a gap of a few thousand rounds would be requested as one set that no source
// can answer, and it would never close however long the follower ran.
func TestCheckpointFollowerPagesAGapDeeperThanOneReplay(t *testing.T) {
	full := backfillChunk
	backfillChunk = 3
	t.Cleanup(func() { backfillChunk = full })

	c := newGenesisRulesClusterOf(t, q3format.Q3ConfigCheckpointConsent)
	observed := observeEVMShard(t, c, c.roots...)
	run := openBackfillFollower(t, c, observed)
	source := &flakySource{suffixClusterSource: suffixClusterSource{roots: c.roots[1:]}}
	run.follower.cm.SetSuffixSources(source)

	run.letTheChainRunPast(t, 8)
	run.holdTheHead(t)
	require.Eventually(t, func() bool {
		st := run.follower.cm.CheckpointStatus()
		return st.Backfill != nil && st.Backfill.Complete() && st.Backfill.Replayed == st.Backfill.To
	}, 120*time.Second, 20*time.Millisecond, "the gap is reconstructed in chunks and consumed")
	st := run.follower.cm.CheckpointStatus()
	require.Equal(t, run.h+1, st.Backfill.From, "the first chunk starts at the gap's first unexecuted round")
	require.Greater(t, st.Backfill.To-st.Backfill.From+1, uint64(6), "the gap is deeper than a couple of chunks")

	// Every request covered at most one chunk, and each attempt's chunks ran on from the one before: the range was never requested as a whole.
	asks := source.asks()
	require.GreaterOrEqual(t, len(asks), 3, "the range was requested in chunks, not as one set")
	served := make([]suffixRange, 0, len(asks))
	for _, ask := range asks {
		require.LessOrEqual(t, ask.to-ask.from+1, backfillChunk, "a request over one replay's bound is one no source can answer")
		served = append(served, ask)
	}
	require.Equal(t, run.h+1, served[0].from)

	// The store holds the whole range, round by round, and the record says it covers it.
	history, err := run.follower.cm.blockStore().ObservationHistory(1, st.Backfill.From, st.Epoch, st.Backfill.To, storage.MaxReplayInputs)
	require.NoError(t, err)
	require.EqualValues(t, st.Backfill.To-st.Backfill.From+1, len(history))
	for i := 1; i < len(history); i++ {
		require.EqualValues(t, history[i-1].RootRound+1, history[i].RootRound)
	}
	require.Empty(t, run.follower.cm.CheckpointStatus().BackfillAttempt)
}

// blockingSource holds every request until released: it stands for a source that accepts the connection and answers slowly, which used to cost
// the consensus loop its whole timeout before the head could be installed.
type blockingSource struct {
	suffixClusterSource
	release  chan struct{}
	once     sync.Once
	calls    atomic.Int64
	canceled atomic.Bool
}

func (s *blockingSource) SuffixObservations(ctx context.Context, fromEpoch, fromRound, toEpoch, toRound uint64) (storage.ReplayInputs, error) {
	s.calls.Add(1)
	select {
	case <-s.release:
	case <-ctx.Done():
		s.canceled.Store(true)
		return storage.ReplayInputs{}, ctx.Err()
	}
	return s.suffixClusterSource.SuffixObservations(ctx, fromEpoch, fromRound, toEpoch, toRound)
}

func (s *blockingSource) letGo() { s.once.Do(func() { close(s.release) }) }

// A retry does not wait for another install: the worker retries what it owes on its own backoff, so a follower whose chain goes quiet after a
// failed attempt still reconstructs the range once a source answers (review #1591b R2-P3-3).
func TestCheckpointFollowerRetriesWithoutAnotherInstall(t *testing.T) {
	c := newGenesisRulesClusterOf(t, q3format.Q3ConfigCheckpointConsent)
	observed := observeEVMShard(t, c, c.roots...)
	run := openBackfillFollower(t, c, observed)
	source := &flakySource{suffixClusterSource: suffixClusterSource{roots: c.roots[1:]}}
	source.fail.Store(true)
	run.follower.cm.SetSuffixSources(source)

	run.letTheChainRunPast(t, 8)
	require.Eventually(t, func() bool {
		st := run.follower.cm.CheckpointStatus()
		return st.BackfillAttempt != "" && st.Backfill != nil && st.Backfill.To > run.h+1
	}, 60*time.Second, 20*time.Millisecond, "the first attempt fails and the head is installed")
	gapFrom := run.follower.cm.CheckpointStatus().Backfill.From

	// The follower is cut off from its peers' state: nothing installs another head, so only the worker's own schedule can retry the range.
	run.blocked.Store(true)
	source.fail.Store(false)
	require.Eventually(t, func() bool {
		st := run.follower.cm.CheckpointStatus()
		return st.Backfill != nil && st.Backfill.Complete()
	}, 90*time.Second, 20*time.Millisecond, "the range is retried without another install")
	st := run.follower.cm.CheckpointStatus()
	require.Equal(t, gapFrom, st.Backfill.From, "the retry starts at the gap's first unexecuted round")
	require.Empty(t, st.BackfillAttempt)
	require.False(t, run.signed.Load(), "a checkpoint follower signs no consensus message")
}

// The commit path never waits for a source: the range is named from what this root holds, and the fetch, the certificates and the staging happen
// off it. A voting node stays responsive while a source is slow, black-holed or answering with a backlog (review #1591b P2-1).
func TestTheCommitPathNeverWaitsForASuffixSource(t *testing.T) {
	c := newGenesisRulesClusterOf(t, q3format.Q3ConfigCheckpointConsent)
	observed := observeEVMShard(t, c, c.roots...)
	run := openBackfillFollower(t, c, observed)
	source := &blockingSource{suffixClusterSource: suffixClusterSource{roots: c.roots[1:]}, release: make(chan struct{})}
	t.Cleanup(source.letGo)
	run.follower.cm.SetSuffixSources(source)

	run.letTheChainRunPast(t, 8)
	require.Eventually(t, func() bool {
		return source.calls.Load() > 0
	}, 60*time.Second, 20*time.Millisecond, "the worker asked the source for the gap")
	// The head is installed and the follower keeps committing although the source has not answered yet: a fetch on the commit path would have
	// held both.
	require.Eventually(t, func() bool {
		return run.follower.cm.CheckpointStatus().Round > run.h+1
	}, 60*time.Second, 20*time.Millisecond, "the jump is installed while the source is still answering")
	installed := run.follower.cm.CheckpointStatus()
	require.Eventually(t, func() bool {
		return run.follower.cm.CheckpointStatus().Round > installed.Round
	}, 60*time.Second, 20*time.Millisecond, "the follower keeps committing while the source is still answering")
	require.Greater(t, source.calls.Load(), int64(0), "the worker is holding the source's answer")
	require.Zero(t, run.follower.cm.CheckpointStatus().Backfill.Replayed, "nothing is staged before the source answers")

	// Released, the same source finishes the range.
	source.letGo()
	run.holdTheHead(t)
	require.Eventually(t, func() bool {
		st := run.follower.cm.CheckpointStatus()
		return st.Backfill != nil && st.Backfill.Complete()
	}, 60*time.Second, 20*time.Millisecond, "the range is reconstructed once the source answers")
	require.False(t, run.signed.Load(), "a checkpoint follower signs no consensus message")
}

// A root that is not started from a checkpoint has no reconstruction to wait for, and a jump it caught up over by a peer's commit QC must not
// hold its observer back: its observer keeps consuming, across a restart too. The gap record such a root writes is the same one a follower
// writes, so the hold has to be asked of the store's checkpoint marker, not of the record (review #1591b R2-P1).
func TestAnOrdinaryRootKeepsObservingAfterAJumpAndARestart(t *testing.T) {
	c := newGenesisRulesClusterOf(t, q3format.Q3ConfigCheckpointConsent)
	observed := observeEVMShard(t, c, c.roots...)
	c.run()
	require.True(t, c.commits(1, 4, 30*time.Second), "the chain commits its first ordinary blocks from its genesis base")
	lagging := c.roots[2]
	require.False(t, lagging.cm.IsCheckpointFollower(), "the fixture root is genesis-started")
	drain := func() func() []storage.ObservationID {
		stopDrain, acks := drainObservationsRecording(t, lagging.cm)
		t.Cleanup(stopDrain)
		return acks
	}
	acks := drain()

	// A restart of a lagging validator: the root is down while the chain commits, and comes back to a head above its own - the jump every
	// recovery over a peer's state makes.
	stop := lagging.stop
	lagging.stop = func() {}
	stop()
	_, start := lagging.cm.blockStore().CommittedPosition()
	reference := c.roots[0]
	require.Eventually(t, func() bool {
		_, round := reference.cm.blockStore().CommittedPosition()
		return round >= start+8
	}, 30*time.Second, 10*time.Millisecond, "the chain commits past the root's position while it is down")
	c.open(lagging)
	lagging.cm.blockStore().SetObservedShard(observed)
	c.runRoot(lagging)
	acks = drain()

	// The jump is installed and recorded, and the observer keeps advancing past it.
	require.Eventually(t, func() bool {
		gap := lagging.cm.blockStore().CheckpointReplayGap()
		return gap != nil && gap.Round > start+1
	}, 60*time.Second, 20*time.Millisecond, "the restarted root caught up over a jump")
	jumped := lagging.cm.blockStore().CheckpointReplayGap()
	require.Eventually(t, func() bool {
		cursor, err := lagging.cm.blockStore().ObservationCursor()
		return err == nil && cursor.Set && (cursor.ID.Epoch > jumped.BelowEpoch ||
			(cursor.ID.Epoch == jumped.BelowEpoch && cursor.ID.Round > jumped.Below))
	}, 60*time.Second, 20*time.Millisecond, "an ordinary root keeps observing past the rounds a jump passed over")

	// And after another restart the same store keeps observing: nothing about the jump, or about having restarted, freezes the observer.
	before := len(acks())
	stop = lagging.stop
	lagging.stop = func() {}
	stop()
	c.open(lagging)
	lagging.cm.blockStore().SetObservedShard(observed)
	c.runRoot(lagging)
	drain()
	require.Eventually(t, func() bool {
		return len(acks()) > before
	}, 60*time.Second, 20*time.Millisecond, "a restarted ordinary root keeps observing")
	cursor, err := lagging.cm.blockStore().ObservationCursor()
	require.NoError(t, err)
	require.True(t, cursor.Set)
	require.Greater(t, cursor.ID.Round, jumped.Below, "the restarted root's observer is not held back at the jump")
}

// The worker runs under the consensus context that named its work, so a root that stops does not keep fetching for up to one attempt's
// timeout: the request is abandoned and the worker exits with the context it was started for (review #1591b R2-P3-1).
func TestTheBackfillWorkerStopsWithTheManager(t *testing.T) {
	c := newGenesisRulesClusterOf(t, q3format.Q3ConfigCheckpointConsent)
	observed := observeEVMShard(t, c, c.roots...)
	run := openBackfillFollower(t, c, observed)
	source := &blockingSource{suffixClusterSource: suffixClusterSource{roots: c.roots[1:]}, release: make(chan struct{})}
	t.Cleanup(source.letGo)
	run.follower.cm.SetSuffixSources(source)

	run.letTheChainRunPast(t, 8)
	require.Eventually(t, func() bool {
		return source.calls.Load() > 0
	}, 60*time.Second, 20*time.Millisecond, "the worker is fetching the gap")

	// The root stops: its run context is cancelled, which is the worker's context too.
	stop := run.follower.stop
	run.follower.stop = func() {}
	stop()
	require.Eventually(t, func() bool {
		return source.canceled.Load()
	}, 30*time.Second, 20*time.Millisecond, "the fetch is abandoned with the consensus context")

	// And the worker does not start another attempt: nothing else is asked for.
	asked := source.calls.Load()
	time.Sleep(time.Second)
	require.Equal(t, asked, source.calls.Load(), "a stopped root asks its sources nothing more")
}

// A gap is closed for the duty only when the observer consumed every round of it. A head installed over an unreconstructed gap is not evidence
// that the observer saw the rounds below it: acknowledging that head would build the observer's state on a hole and attribute a publication
// first seen inside the hole to a later position, so the store holds the entries above the gap's start back until a certified replay covers the
// range, and the range then goes through the queue in commit order like any other history.
func TestCheckpointFollowerConsumesEveryRoundBeforeTheGapIsClosed(t *testing.T) {
	c := newGenesisRulesClusterOf(t, q3format.Q3ConfigCheckpointConsent)
	observed := observeEVMShard(t, c, c.roots...)
	run, acks := openBackfillFollowerRecording(t, c, observed)
	source := &flakySource{suffixClusterSource: suffixClusterSource{roots: c.roots[1:]}}
	run.follower.cm.SetSuffixSources(source)

	run.letTheChainRunPast(t, 8)
	run.holdTheHead(t)
	require.Eventually(t, func() bool {
		st := run.follower.cm.CheckpointStatus()
		return st.Backfill != nil && st.Backfill.Complete()
	}, 60*time.Second, 20*time.Millisecond, "the first jump's range is reconstructed and consumed")
	first := run.follower.cm.CheckpointStatus().Backfill.To

	// The next jump's reconstruction fails: the head is installed over rounds nothing has reconstructed, and the observer must not consume it.
	source.fail.Store(true)
	run.letTheChainRunPast(t, 4)
	require.Eventually(t, func() bool {
		st := run.follower.cm.CheckpointStatus()
		return st.BackfillAttempt != "" && st.Backfill != nil && st.Backfill.To > first
	}, 60*time.Second, 20*time.Millisecond, "the failed attempt is reported and the head is installed anyway")
	failed := run.follower.cm.CheckpointStatus()
	require.Equal(t, "replayed", failed.Backfill.State, "the rounds below the failed range are still accounted for")
	require.EqualValues(t, first, failed.Backfill.Replayed)
	require.False(t, failed.Backfill.Complete(), "the gap is not closed while the rounds above it are unconsumed")

	// The source answers again: the range is reconstructed from where the record ends and consumed in order, and only then is it complete.
	source.fail.Store(false)
	run.letTheChainRunPast(t, 3)
	require.Eventually(t, func() bool {
		st := run.follower.cm.CheckpointStatus()
		return st.Backfill != nil && st.Backfill.Replayed > failed.Backfill.Replayed
	}, 90*time.Second, 20*time.Millisecond, "the retry reconstructs the range the failed attempt owed")
	// The chain keeps jumping the follower faster than the observer consumes, so the range is held once the retry staged it.
	run.holdTheHead(t)
	// Every round of the gap was consumed by the observer, once, in commit order, before the duty may call it complete: a completion that
	// skipped the rounds between the failed attempt and the retry would show up here as a hole.
	consumed := func(st CheckpointStatus, acked []storage.ObservationID) uint64 {
		next := st.Backfill.From
		for _, id := range acked {
			if id.Epoch != st.Epoch || id.Round < st.Backfill.From || id.Round > st.Backfill.To {
				continue
			}
			if id.Round != next {
				return 0
			}
			next++
		}
		return next
	}
	require.Eventually(t, func() bool {
		st := run.follower.cm.CheckpointStatus()
		return st.Backfill != nil && st.Backfill.Complete() && st.Backfill.To >= failed.Backfill.To &&
			consumed(st, acks()) == st.Backfill.To+1
	}, 90*time.Second, 20*time.Millisecond, "the range the failed attempt owed is reconstructed and consumed in order")
	closed := run.follower.cm.CheckpointStatus()
	require.EqualValues(t, closed.Backfill.To, closed.Backfill.Replayed)

	// And over the whole run the observer never acknowledged a round above one it had not consumed: its history has no hole.
	acked := acks()
	for i := 1; i < len(acked); i++ {
		prev, cur := acked[i-1], acked[i]
		if cur.Epoch != prev.Epoch {
			require.Greater(t, cur.Epoch, prev.Epoch, "the observer's positions move forward")
			continue
		}
		require.Equal(t, prev.Round+1, cur.Round, "acknowledged %d after %d: the observer skipped a round", cur.Round, prev.Round)
	}
	require.False(t, run.signed.Load(), "a checkpoint follower signs no consensus message")
}

// A failed attempt followed by a second jump is retried from the gap's start, not from the round the second jump stood at: the rounds the
// first jump passed over are what the observer is missing, and installing a head again does not reconstruct them.
func TestCheckpointFollowerRetriesTheGapFromItsStartAfterASecondJump(t *testing.T) {
	c := newGenesisRulesClusterOf(t, q3format.Q3ConfigCheckpointConsent)
	observed := observeEVMShard(t, c, c.roots...)
	run := openBackfillFollower(t, c, observed)
	source := &flakySource{suffixClusterSource: suffixClusterSource{roots: c.roots[1:]}}
	source.fail.Store(true)
	run.follower.cm.SetSuffixSources(source)

	run.letTheChainRunPast(t, 8)
	require.Eventually(t, func() bool {
		st := run.follower.cm.CheckpointStatus()
		return st.BackfillAttempt != "" && st.Backfill != nil && st.Backfill.To > run.h+1
	}, 60*time.Second, 20*time.Millisecond, "the first attempt fails")
	gapFrom := run.follower.cm.CheckpointStatus().Backfill.From
	first := run.follower.cm.CheckpointStatus().Backfill.To

	// A second jump, still with no source: the head is installed and the attempt is made for the gap as a whole.
	run.letTheChainRunPast(t, 6)
	require.Eventually(t, func() bool {
		st := run.follower.cm.CheckpointStatus()
		return st.Backfill.To > first
	}, 60*time.Second, 20*time.Millisecond, "the second jump is installed and recorded")
	from := make([]uint64, 0, len(source.asks()))
	for _, ask := range source.asks() {
		from = append(from, ask.from)
	}
	require.Contains(t, from, gapFrom, "the second attempt covers the rounds from the gap's start, not from the head it stands at")
	require.NotContains(t, from, first+1, "an attempt that starts after the last installed round leaves the gap behind")
}

// An unavailable source costs one attempt per backoff interval, not one per install: the follower keeps committing, stays pending on the whole
// gap, and signs nothing.
func TestCheckpointFollowerBacksOffAnUnavailableSource(t *testing.T) {
	c := newGenesisRulesClusterOf(t, q3format.Q3ConfigCheckpointConsent)
	observed := observeEVMShard(t, c, c.roots...)
	run := openBackfillFollower(t, c, observed)
	source := &flakySource{suffixClusterSource: suffixClusterSource{roots: c.roots[1:]}}
	source.fail.Store(true)
	run.follower.cm.SetSuffixSources(source)

	run.letTheChainRunPast(t, 8)
	require.Eventually(t, func() bool {
		st := run.follower.cm.CheckpointStatus()
		return st.BackfillAttempt != "" && st.Backfill != nil && st.Backfill.To > run.h+1
	}, 60*time.Second, 20*time.Millisecond, "the first attempt fails")

	// The chain keeps committing: many heads are installed, and the reconstruction is attempted on the backoff, not on each one.
	beforeIn, beforeJumps := len(source.asks()), run.follower.cm.CheckpointStatus().RecoveryJumps
	require.Eventually(t, func() bool {
		return run.follower.cm.CheckpointStatus().RecoveryJumps >= beforeJumps+4
	}, 90*time.Second, 20*time.Millisecond, "the follower installs four more heads while the source is unavailable")
	attempts := len(source.asks()) - beforeIn
	require.LessOrEqual(t, attempts, 4, "the attempts back off (1 s, 2 s, 4 s, ...), so four installs are not four attempts")
	require.GreaterOrEqual(t, attempts, 1, "an unavailable source is still retried")

	st := run.follower.cm.CheckpointStatus()
	require.Equal(t, "pending", st.Backfill.State, "nothing was reconstructed")
	require.EqualValues(t, run.h+1, st.Backfill.From)
	require.Zero(t, st.Backfill.Replayed)
	require.NotEmpty(t, st.BackfillAttempt)
	require.False(t, run.signed.Load(), "a checkpoint follower signs no consensus message")
}

// Without a source that can prove the range, the follower advances exactly as it did before// Without a source that can prove the range, the follower advances exactly as it did before// Without a source that can prove the range, the follower advances exactly as it did before: the jump is installed, the gap is reported by
// range with the reason, and nothing is ever put in the observer's queue that the chain did not certify.
func TestCheckpointFollowerReportsTheGapWhenNoSourceCanProveIt(t *testing.T) {
	for name, source := range map[string]SuffixSource{
		"no source configured":                    nil,
		"a source that answers for another range": suffixWrongRange{},
		"a source that cannot answer":             suffixClusterSource{fail: storage.ErrObservationHistory},
	} {
		t.Run(name, func(t *testing.T) {
			c := newGenesisRulesClusterOf(t, q3format.Q3ConfigCheckpointConsent)
			observed := observeEVMShard(t, c, c.roots...)
			run := openBackfillFollower(t, c, observed)
			if source != nil {
				run.follower.cm.SetSuffixSources(source)
			}
			run.letTheChainRunPast(t, 8)

			require.Eventually(t, func() bool {
				st := run.follower.cm.CheckpointStatus()
				return st.Round > run.h+1 && st.RecoveryJumps >= 1
			}, 30*time.Second, 20*time.Millisecond, "the follower installs the far head")

			st := run.follower.cm.CheckpointStatus()
			require.NotNil(t, st.Backfill)
			require.Equal(t, "pending", st.Backfill.State, "nothing was reconstructed")
			require.EqualValues(t, run.h+1, st.Backfill.From)
			require.Greater(t, st.Backfill.To, run.h+1, "the gap names the head the jump installed")
			require.LessOrEqual(t, st.Backfill.To, st.Round)
			require.Zero(t, st.Backfill.Replayed)
			require.NotEmpty(t, st.BackfillAttempt, "the report says why the range could not be reconstructed")
			require.Less(t, st.ContiguousRound, st.Round)
			require.False(t, run.signed.Load())
		})
	}
}

// suffixWrongRange answers every request with a set shifted by one round: the follower must refuse it, because a set that does not start at
// the round the jump left unexecuted would leave the first of them unaccounted for.
type suffixWrongRange struct{}

func (suffixWrongRange) Name() string { return "shifted" }

func (suffixWrongRange) SuffixObservations(_ context.Context, fromEpoch, fromRound, toEpoch, toRound uint64) (storage.ReplayInputs, error) {
	set := storage.ReplayInputs{Epoch: toEpoch, Round: toRound + 1}
	for round := fromRound + 1; round <= toRound+1; round++ {
		set.Inputs = append(set.Inputs, storage.ObservationInput{RootEpoch: fromEpoch, RootRound: round, ParentRound: round - 1,
			BlockHash: [32]byte{byte(round)}, StateRoot: [32]byte{byte(round), 0xaa}})
	}
	return set, nil
}
