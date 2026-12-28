package consensus

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	q3format "github.com/unicitynetwork/bft-core/core/epoch/format"
	backoff "github.com/unicitynetwork/bft-core/core/epoch/rules/backoff"
	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	q3active "github.com/unicitynetwork/bft-core/core/epoch/runtime"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	testlogger "github.com/unicitynetwork/bft-core/internal/testutils/logger"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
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
	// Once set, the source has evicted every earlier epoch and round.
	floorEpoch atomic.Uint64
	floorRound atomic.Uint64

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
	if epoch := s.floorEpoch.Load(); epoch != 0 &&
		(fromEpoch < epoch || fromEpoch == epoch && fromRound <= s.floorRound.Load()) {
		return storage.ReplayInputs{}, fmt.Errorf("%w: the older observations were evicted", storage.ErrObservationHistory)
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
			store := cm.blockStore()
			pending, _, err := store.PendingObservations(64)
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
			cm.RefreshVRDuties(store) // like the registry coordinator after acknowledging observations
		}
	}()
	var once sync.Once
	return func() { once.Do(func() { close(stopCh); <-done }) }, func() []storage.ObservationID {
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

// jumpedFrom is the round the follower's first jump stood at: the last block it executed before rounds were installed over it. It is the
// import's position unless the follower executed the first blocks after it in order before it fell behind, which a loaded machine can make it do.
func (run *backfillRun) jumpedFrom(t *testing.T) uint64 {
	t.Helper()
	gap := run.follower.cm.blockStore().CheckpointReplayGap()
	require.NotNil(t, gap, "the follower jumped")
	require.GreaterOrEqual(t, gap.Below, run.h, "the jump stands at or above the import's position")
	return gap.Below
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
	require.NoError(t, c.handoff(func() abdrc.HandoffApprovalMsg { return c.plan(nil) }))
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
	c.net.setFilter(func(from, to peer.ID, msg any) bool {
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
	})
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
	}, 2*backfillRetryMax+30*time.Second, 20*time.Millisecond, "the follower installed a head it reconstructed the rounds to")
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
	require.Equal(t, run.jumpedFrom(t), st.ContiguousRound, "the contiguous round still stops at the jump")
	require.Equal(t, "complete", st.Backfill.State)
	require.Equal(t, run.jumpedFrom(t)+1, st.Backfill.From, "the range starts at the round after the last block the follower executed")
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
	require.Equal(t, run.jumpedFrom(t)+1, st.Backfill.From, "the reconstruction still starts at the first unexecuted round")
	// The rounds the failed attempt owed were answered from certificates on the retry, and the record no longer stops below them: the range
	// the follower owes is the whole gap again, reconstructed to the head the last jump installed.
	require.Equal(t, run.jumpedFrom(t)+1, st.Backfill.From, "the reconstruction still starts at the first unexecuted round")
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
	require.Equal(t, run.jumpedFrom(t)+1, gapFrom, "the gap starts at the round after the last block the follower executed")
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
	require.Equal(t, run.jumpedFrom(t)+1, st.Backfill.From, "the first chunk starts at the gap's first unexecuted round")
	require.Greater(t, st.Backfill.To-st.Backfill.From+1, uint64(6), "the gap is deeper than a couple of chunks")

	// Every request covered at most one chunk, and each attempt's chunks ran on from the one before: the range was never requested as a whole.
	asks := source.asks()
	require.GreaterOrEqual(t, len(asks), 3, "the range was requested in chunks, not as one set")
	served := make([]suffixRange, 0, len(asks))
	for _, ask := range asks {
		require.LessOrEqual(t, ask.to-ask.from+1, backfillChunk, "a request over one replay's bound is one no source can answer")
		served = append(served, ask)
	}
	// The chunks are planned from the head down, so which request reached the gap's first round depends on how far the first install
	// jumped; that one of them did does not.
	lowest := served[0].from
	for _, ask := range served {
		lowest = min(lowest, ask.from)
	}
	require.Equal(t, run.jumpedFrom(t)+1, lowest, "the range was requested down to the gap's first unexecuted round")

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
	require.EqualValues(t, run.jumpedFrom(t)+1, st.Backfill.From)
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
			require.EqualValues(t, run.jumpedFrom(t)+1, st.Backfill.From)
			require.Greater(t, st.Backfill.To, run.h+1, "the gap names the head the jump installed")
			require.LessOrEqual(t, st.Backfill.To, st.Round)
			require.Zero(t, st.Backfill.Replayed)
			require.Eventually(t, func() bool {
				return strings.Contains(run.follower.cm.CheckpointStatus().BackfillAttempt, "configure a source retaining that history")
			}, 10*time.Second, 20*time.Millisecond, "the failed reconstruction names the operator recovery options")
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

// A range deeper than one export is reconstructed from the head down: each chunk ends at a position already proved committed (the installed
// head, or the start of the run above it), so no chunk ends where a source chose. A run near the head is extended up to it.
func TestSuffixChunksEndAtAuthenticatedPositions(t *testing.T) {
	rng := suffixRange{fromEpoch: 2, from: 41, toEpoch: 2, to: 100}
	run := func(below, to uint64) storage.SuffixSegment {
		return storage.SuffixSegment{BelowEpoch: 2, Below: below, ToEpoch: 2, To: to}
	}
	type want struct {
		from, end uint64
		below     any
		atHead    bool
	}
	for name, tc := range map[string]struct {
		runs []storage.SuffixSegment
		want *want
	}{
		"nothing staged: the top chunk ends at the head":             {nil, &want{from: 91, end: 100, atHead: true}},
		"a run from the head down: the next chunk ends at its start": {[]storage.SuffixSegment{run(83, 100)}, &want{from: 74, end: 83}},
		"the bottom chunk continues from the range's start":          {[]storage.SuffixSegment{run(47, 100)}, &want{from: 41, end: 47, below: uint64(40)}},
		"a run near the head is extended to it":                      {[]storage.SuffixSegment{run(60, 95)}, &want{from: 96, end: 100, below: uint64(95), atHead: true}},
		"a run far below the head starts a new one at the head":      {[]storage.SuffixSegment{run(60, 70)}, &want{from: 91, end: 100, atHead: true}},
		"the highest run decides":                                    {[]storage.SuffixSegment{run(50, 60), run(85, 100)}, &want{from: 76, end: 85}},
		"a run that reaches the start covers the range":              {[]storage.SuffixSegment{run(40, 100)}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			c, more, err := planSuffixChunk(rng, nil, tc.runs, 10)
			require.NoError(t, err)
			if tc.want == nil {
				require.False(t, more)
				return
			}
			require.True(t, more)
			require.Equal(t, *tc.want, want{from: c.from, end: c.end, below: chunkBelow(c), atHead: c.atHead})
		})
	}
}

func chunkBelow(c suffixChunk) any {
	if c.below == nil {
		return nil
	}
	return *c.below
}

// A range that crosses an epoch switch is reconstructed one epoch's part at a time, the lowest first. The old epoch's part ends exactly at its
// sealed snapshot S_e from the verified activation; the new epoch's part starts at the child of its anchor and is recorded after S_e, so the
// parts chain into one run and the tail between them is left out. A range without the crossing's activation is not planned at all.
func TestSuffixChunksCrossAnEpochAtItsSealedSnapshot(t *testing.T) {
	// epoch 2 from round 41, sealed at 60, epoch 3 anchored at 63 (the tail is 61..63), the head at (3, 100)
	cross := []suffixCrossing{{epoch: 2, sealed: 60, root: []byte{1}, anchor: 63}}
	rng := suffixRange{fromEpoch: 2, from: 41, toEpoch: 3, to: 100}
	seg := func(be, below, te, to uint64) storage.SuffixSegment {
		return storage.SuffixSegment{BelowEpoch: be, Below: below, ToEpoch: te, To: to}
	}
	type want struct {
		epoch, from, end uint64
		below            any
		after            storage.ObservationID
		atHead, sealed   bool
	}
	for name, tc := range map[string]struct {
		rng  suffixRange
		runs []storage.SuffixSegment
		want *want
	}{
		"the old epoch first, from its sealed snapshot down": {rng, nil,
			&want{epoch: 2, from: 51, end: 60, after: storage.ObservationID{Epoch: 2, Round: 40}, sealed: true}},
		"the old epoch's bottom chunk continues from the range's start": {rng, []storage.SuffixSegment{seg(2, 48, 2, 60)},
			&want{epoch: 2, from: 41, end: 48, below: uint64(40), after: storage.ObservationID{Epoch: 2, Round: 40}}},
		"the old epoch done: the new one from its head down": {rng, []storage.SuffixSegment{seg(2, 40, 2, 60)},
			&want{epoch: 3, from: 91, end: 100, after: storage.ObservationID{Epoch: 2, Round: 60}, atHead: true}},
		"the new epoch's bottom chunk starts at its anchor, after S_e": {rng, []storage.SuffixSegment{seg(2, 40, 2, 60), seg(3, 70, 3, 100)},
			&want{epoch: 3, from: 64, end: 70, below: uint64(63), after: storage.ObservationID{Epoch: 2, Round: 60}}},
		"the crossing joined: the range is covered": {rng, []storage.SuffixSegment{seg(2, 40, 3, 100)}, nil},
		"a range that starts past S_e crosses from its start": {suffixRange{fromEpoch: 2, from: 62, toEpoch: 3, to: 70}, nil,
			&want{epoch: 3, from: 64, end: 70, below: uint64(63), after: storage.ObservationID{Epoch: 2, Round: 61}, atHead: true}},
	} {
		t.Run(name, func(t *testing.T) {
			c, more, err := planSuffixChunk(tc.rng, cross, tc.runs, 10)
			require.NoError(t, err)
			if tc.want == nil {
				require.False(t, more)
				return
			}
			require.True(t, more)
			require.Equal(t, *tc.want, want{epoch: c.epoch, from: c.from, end: c.end, below: chunkBelow(c), after: c.after, atHead: c.atHead,
				sealed: c.sealed != nil})
		})
	}

	_, _, err := planSuffixChunk(rng, nil, nil, 10)
	require.ErrorIs(t, err, errCrossingUnverified, "without the activation the old epoch's end is not authenticated: nothing is planned")
	_, _, err = planSuffixChunk(rng, cross, []storage.SuffixSegment{seg(2, 40, 2, 60), seg(3, 63, 3, 100)}, 10)
	var unfit *unfitRunError
	require.ErrorAs(t, err, &unfit, "a run that reaches the anchor without its crossing is not continued from: the worker drops it")
	require.True(t, unfit.pending)
	require.ErrorIs(t, err, storage.ErrSuffixReplay)
}

// Review round 5, P1: a head installed in the old epoch's tail is judged against itself, so a failed attempt can leave a run that ends past
// S_e and does not reach the gap. Every ordering of that with the crossing has to be planned on - a run through S_e covers the old part up to
// S_e, and a run wholly in the tail is not part of the range - and the planner must never refuse a state its own staging produced.
func TestSuffixChunksContinueFromARunInTheOldEpochsTail(t *testing.T) {
	cross := []suffixCrossing{{epoch: 2, sealed: 60, root: []byte{1}, anchor: 63}}
	rng := suffixRange{fromEpoch: 2, from: 41, toEpoch: 3, to: 100}
	seg := func(be, below, te, to uint64) storage.SuffixSegment {
		return storage.SuffixSegment{BelowEpoch: be, Below: below, ToEpoch: te, To: to}
	}
	// the reviewer's probe: the head chunk [53,62] of a range that ended in the tail, then a range into epoch 3
	c, more, err := planSuffixChunk(rng, cross, []storage.SuffixSegment{seg(2, 52, 2, 62)}, 10)
	require.NoError(t, err)
	require.True(t, more)
	require.Equal(t, []uint64{2, 43, 52}, []uint64{c.epoch, c.from, c.end}, "the old part continues below the run, which covers it up to S_e")
	require.Nil(t, c.sealed, "the chunk ends at the run's start, not at S_e")

	c, more, err = planSuffixChunk(rng, cross, []storage.SuffixSegment{seg(2, 40, 2, 62)}, 10)
	require.NoError(t, err)
	require.True(t, more)
	require.Equal(t, []uint64{3, 91, 100}, []uint64{c.epoch, c.from, c.end}, "a run from the gap through S_e covers the old part")
	require.Equal(t, storage.ObservationID{Epoch: 2, Round: 60}, c.after)

	c, more, err = planSuffixChunk(rng, cross, []storage.SuffixSegment{seg(2, 40, 2, 55), seg(2, 61, 2, 62)}, 10)
	require.NoError(t, err)
	require.True(t, more)
	require.Equal(t, []uint64{2, 56, 60}, []uint64{c.epoch, c.from, c.end}, "a pending run wholly in the tail is not part of the range")
	require.NotNil(t, c.sealed)
}

// replayRun is a run of committed observations of one epoch, rounds [from, to], each the child of the round before: what a source answers
// for a chunk when no round in it is a timeout.
func replayRun(epoch, from, to uint64) []storage.ObservationInput {
	var out []storage.ObservationInput
	for round := from; round <= to; round++ {
		out = append(out, storage.ObservationInput{RootEpoch: epoch, RootRound: round, ParentRound: round - 1,
			BlockHash: [32]byte{byte(round), byte(epoch)}, StateRoot: [32]byte{byte(round), byte(epoch), 0xaa}})
	}
	return out
}

// planToTheEnd runs the worker's loop over a real store with a source that answers every chunk with the committed chain: plan, stage what
// the judge would accept, plan again. A plan that cannot continue drops the unfit run, as the worker does. It returns the record once the
// plan says the range is covered, with how many runs it dropped, and fails if it never does.
func planToTheEnd(t *testing.T, db storage.BoltDB, rng suffixRange, cross []suffixCrossing) (*storage.SuffixReplay, int) {
	t.Helper()
	dropped := 0
	for range 100 {
		rec, err := db.SuffixReplay()
		require.NoError(t, err)
		var runs []storage.SuffixSegment
		if rec != nil {
			runs = append(runs, storage.SuffixSegment{BelowEpoch: rec.BelowEpoch, Below: rec.Below, ToEpoch: rec.ToEpoch, To: rec.To})
			if rec.Pending != nil {
				runs = append(runs, *rec.Pending)
			}
		}
		c, more, err := planSuffixChunk(rng, cross, runs, 10)
		var unfit *unfitRunError
		if errors.As(err, &unfit) {
			require.NoError(t, db.DiscardSuffixRun(unfit.pending))
			dropped++
			continue
		}
		require.NoError(t, err)
		if !more {
			return rec, dropped
		}
		set := replayRun(c.epoch, c.from, c.end)
		after := storage.ObservationID{Epoch: c.epoch, Round: c.from - 1}
		if c.from-1 == c.base {
			after = c.after
		}
		_, err = db.StageSuffixReplay(after.Epoch, after.Round, c.epoch, c.end, set)
		require.NoError(t, err, "staging the chunk %d [%d,%d] after (%d,%d)", c.epoch, c.from, c.end, after.Epoch, after.Round)
	}
	t.Fatal("the plan never covered the range")
	return nil, dropped
}

// The safety net: a record this code does not write (a run at an entered epoch's anchor without its crossing) is dropped and the range is
// planned again, so even a state the plan cannot continue from has a way forward.
func TestSuffixReconstructionDropsARunItCannotContinue(t *testing.T) {
	cross := []suffixCrossing{{epoch: 2, sealed: 60, root: []byte{1}, anchor: 63}}
	db, err := storage.NewBoltStorage(filepath.Join(t.TempDir(), "root.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	_, err = db.StageSuffixReplay(2, 40, 2, 60, replayRun(2, 41, 60))
	require.NoError(t, err)
	_, err = db.StageSuffixReplay(3, 63, 3, 100, replayRun(3, 64, 100))
	require.NoError(t, err, "a single-epoch run from the anchor, which a crossing range never records")
	rec, dropped := planToTheEnd(t, db, suffixRange{fromEpoch: 2, from: 61, toEpoch: 3, to: 100}, cross)
	require.Equal(t, 1, dropped)
	require.Equal(t, []uint64{2, 40, 3, 100}, []uint64{rec.BelowEpoch, rec.Below, rec.ToEpoch, rec.To})
}

// The same orderings over a real store, through to the covered range: every one ends in one run from the range's start into epoch 3, with
// epoch 2's tail recorded. Before the fix the first ordering was refused on every install and retry, and only a re-import cleared it.
func TestSuffixReconstructionRecoversFromEveryTailOrdering(t *testing.T) {
	cross := []suffixCrossing{{epoch: 2, sealed: 60, root: []byte{1}, anchor: 63}}
	for name, tc := range map[string]struct {
		before func(t *testing.T, db storage.BoltDB) // what earlier attempts staged
		rng    suffixRange
		below  uint64 // the run the range ends in starts after this round of epoch 2
		tail   storage.UnverifiedReplay
	}{
		"a failed attempt left an unjoined run ending in the tail": {
			before: func(t *testing.T, db storage.BoltDB) {
				_, err := db.StageSuffixReplay(2, 52, 2, 62, replayRun(2, 53, 62))
				require.NoError(t, err)
			},
			rng: suffixRange{fromEpoch: 2, from: 41, toEpoch: 3, to: 100}, below: 40,
			tail: storage.UnverifiedReplay{FromEpoch: 2, FromRound: 61, ToEpoch: 2, ToRound: 63},
		},
		"a pending run lies wholly in the tail": {
			before: func(t *testing.T, db storage.BoltDB) {
				_, err := db.StageSuffixReplay(2, 40, 2, 55, replayRun(2, 41, 55))
				require.NoError(t, err)
				_, err = db.StageSuffixReplay(2, 61, 2, 62, replayRun(2, 62, 62))
				require.NoError(t, err)
			},
			rng: suffixRange{fromEpoch: 2, from: 56, toEpoch: 3, to: 100}, below: 40,
			tail: storage.UnverifiedReplay{FromEpoch: 2, FromRound: 61, ToEpoch: 2, ToRound: 63},
		},
		"the attempt failed after the crossing started": {
			before: func(t *testing.T, db storage.BoltDB) {
				_, err := db.StageSuffixReplay(2, 40, 2, 60, replayRun(2, 41, 60))
				require.NoError(t, err)
				_, err = db.StageSuffixReplay(3, 89, 3, 100, replayRun(3, 90, 100))
				require.NoError(t, err)
			},
			rng: suffixRange{fromEpoch: 2, from: 61, toEpoch: 3, to: 120}, below: 40,
			tail: storage.UnverifiedReplay{FromEpoch: 2, FromRound: 61, ToEpoch: 2, ToRound: 63},
		},
		"the gap's run ended in the tail before the crossing": {
			before: func(t *testing.T, db storage.BoltDB) {
				_, err := db.StageSuffixReplay(2, 40, 2, 62, replayRun(2, 41, 62))
				require.NoError(t, err)
			},
			rng: suffixRange{fromEpoch: 2, from: 63, toEpoch: 3, to: 100}, below: 40,
			tail: storage.UnverifiedReplay{FromEpoch: 2, FromRound: 63, ToEpoch: 2, ToRound: 63},
		},
	} {
		t.Run(name, func(t *testing.T) {
			db, err := storage.NewBoltStorage(filepath.Join(t.TempDir(), "root.db"))
			require.NoError(t, err)
			t.Cleanup(func() { _ = db.Close() })
			tc.before(t, db)
			rec, dropped := planToTheEnd(t, db, tc.rng, cross)
			require.Zero(t, dropped, "a run this reconstruction staged is continued from, never dropped")
			require.NotNil(t, rec)
			require.Equal(t, []uint64{2, tc.below, 3, tc.rng.to}, []uint64{rec.BelowEpoch, rec.Below, rec.ToEpoch, rec.To}, "one run into epoch 3")
			require.Contains(t, rec.Tails, tc.tail)
		})
	}
}

// suffixTampered answers with the cluster's own export, altered: the follower must refuse every alteration that would make the set something
// other than the committed chain over the range, however well-formed the result is.
type suffixTampered struct {
	suffixClusterSource
	name   string
	mutate func(*storage.ReplayInputs)
}

func (s suffixTampered) Name() string { return s.name }

func (s suffixTampered) SuffixObservations(ctx context.Context, fromEpoch, fromRound, toEpoch, toRound uint64) (storage.ReplayInputs, error) {
	set, err := s.suffixClusterSource.SuffixObservations(ctx, fromEpoch, fromRound, toEpoch, toRound)
	if err != nil || len(set.Inputs) < 3 {
		return set, err
	}
	set.Inputs = slices.Clone(set.Inputs)
	s.mutate(&set)
	return set, nil
}

// A source that omits a committed round and bridges the parent link, or presents another shard state at a round, is refused: the omitted
// block's child carries its own certificate naming its real parent, and the shard state's path no longer leads to the root its block's
// certificate signs. Nothing it sent reaches the observer's queue.
func TestCheckpointFollowerRefusesASourceThatRewritesTheChain(t *testing.T) {
	for name, mutate := range map[string]func(*storage.ReplayInputs){
		"an omitted round, its child re-parented": func(set *storage.ReplayInputs) {
			mid := len(set.Inputs) / 2
			set.Inputs[mid+1].ParentRound = set.Inputs[mid-1].RootRound
			set.Inputs = slices.Delete(set.Inputs, mid, mid+1)
		},
		"another shard state at a round": func(set *storage.ReplayInputs) {
			mid := len(set.Inputs) / 2
			o := set.Inputs[mid]
			proof := *o.Proof
			ir := *proof.IR
			ir.Hash = bytes.Repeat([]byte{0xee}, 32)
			proof.IR = &ir
			uc := *proof.UC
			uc.InputRecord = &ir
			proof.UC = &uc
			o.Proof, o.StateRoot = &proof, [32]byte(ir.Hash)
			set.Inputs[mid] = o
		},
	} {
		t.Run(name, func(t *testing.T) {
			c := newGenesisRulesClusterOf(t, q3format.Q3ConfigCheckpointConsent)
			observed := observeEVMShard(t, c, c.roots...)
			run := openBackfillFollower(t, c, observed)
			run.follower.cm.SetSuffixSources(suffixTampered{suffixClusterSource: suffixClusterSource{roots: c.roots[1:]}, name: name, mutate: mutate})
			run.letTheChainRunPast(t, 8)

			require.Eventually(t, func() bool {
				st := run.follower.cm.CheckpointStatus()
				return st.Round > run.h+1 && st.RecoveryJumps >= 1 && st.BackfillAttempt != ""
			}, 30*time.Second, 20*time.Millisecond, "the follower installs the far head and reports the refused attempt")

			st := run.follower.cm.CheckpointStatus()
			require.Equal(t, "pending", st.Backfill.State, "nothing was reconstructed")
			require.Zero(t, st.Backfill.Replayed)
			replay, err := run.follower.cm.blockStore().SuffixReplay()
			require.NoError(t, err)
			require.Nil(t, replay, "nothing the source sent was staged")
		})
	}
}

// vrDutyOf is the follower's VR duty as a generation that projects a validator registry derives it: the harness chain projects none, so
// its own report calls the duty reconstructed whatever the history holds. The duty is derived here from a committed registry state with an
// acknowledged result and nothing open, over the follower's own store - its replay gap, its reconstruction and its backlog, the inputs
// Duties assembles - so what decides it is exactly the observer's history.
func vrDutyOf(t *testing.T, cm *ConsensusManager) storage.DutyStatus {
	t.Helper()
	store := cm.blockStore()
	backlog, err := store.ReplayStatus(64)
	if err != nil {
		return storage.DutyStatus{Kind: storage.DutyVR, State: storage.DutyMissing, Detail: err.Error()}
	}
	return storage.VRDuty(quietVRState, &storage.VRObservation{Gap: store.CheckpointReplayGap(), Backfill: store.SuffixBackfill(),
		Backlog: backlog, ProofGap: store.ReplayProofGap()})
}

// quietVRState is a committed registry state with an acknowledged result and no open intent, staged primary or owed witness.
var quietVRState = func() []byte {
	raw, err := rootregistry.RootState{Backoff: backoff.HandoffBackoff{Epoch: 1, N: 4, Intent: make([]byte, 32)}, Acknowledged: [32]byte{0x01}}.Encode()
	if err != nil {
		panic(err)
	}
	return raw
}()

func leaveBackfillGapInEpochTwo(t *testing.T, run *backfillRun) {
	t.Helper()
	run.letTheChainRunPast(t, 6)
	require.Eventually(t, func() bool {
		st := run.follower.cm.CheckpointStatus()
		return st.Backfill != nil && st.BackfillAttempt != ""
	}, 30*time.Second, 20*time.Millisecond, "the jump in epoch 2 leaves a gap no source reconstructs")
	require.EqualValues(t, 2, run.follower.cm.blockStore().CheckpointReplayGap().BelowEpoch)
}

func switchBackfillClusterToEpochThree(t *testing.T, c *rulesCluster) {
	t.Helper()
	signers := map[string]abcrypto.Signer{}
	for _, r := range c.roots {
		signers[r.node.PeerConf.ID.String()] = r.node.Signer
	}
	// the previous handoff was root-only: the EVM shard certifies a block after its frozen parent before the next Prepare may bind one
	c.certifyShard()
	require.NoError(t, c.handoff(func() abdrc.HandoffApprovalMsg { return c.planNext(signers) }))
	c.all(60*time.Second, "the incumbents install epoch 3", func(r *rulesRoot) bool { return r.cm.InstalledRootEpoch() == 3 })
}

// crossIntoTheNextEpoch leaves the follower a gap in epoch 2 that no source reconstructs (none is configured yet), then hands the chain off to
// epoch 3: the follower, which does not hold the commit of the handoff, acquires the activation from a root peer and switches. Its gap
// still starts in epoch 2. It returns epoch 2's sealed snapshot and epoch 3's anchor from the follower's own verified activation.
func crossIntoTheNextEpoch(t *testing.T, run *backfillRun) suffixCrossing {
	t.Helper()
	leaveBackfillGapInEpochTwo(t, run)
	switchBackfillClusterToEpochThree(t, run.cluster)
	require.Eventually(t, func() bool { return run.follower.cm.InstalledRootEpoch() == 3 }, 90*time.Second, 50*time.Millisecond,
		"the follower acquires epoch 3's activation from a peer and switches")
	crossing, err := run.follower.cm.suffixCrossings(suffixRange{fromEpoch: 2, from: 1, toEpoch: 3, to: 1})
	require.NoError(t, err)
	require.Len(t, crossing, 1)
	require.Greater(t, crossing[0].sealed, run.h, "the gap starts before epoch 2's sealed snapshot: the range crosses it")
	return crossing[0]
}

// The case the testnet's 20-minute epochs make routine: a checkpoint follower falls behind, is carried over rounds by a QC jump, and catches
// up across an epoch switch. Its gap starts in the old epoch and ends in the new one. It is reconstructed in two runs that chain into one:
// epoch 2's ends exactly at the sealed snapshot S_2 its verified activation names (certified by S_2's own QC, which certifies the snapshot's
// root), and epoch 3's starts at the child of its anchor. The tail between is left out, and frozen once the observer has consumed S_2. The
// VR duty then reaches Reconstructed: the follower's history is whole again.
func TestCheckpointFollowerReconstructsAGapAcrossAnEpochSwitch(t *testing.T) {
	c := newGenesisRulesClusterOf(t, q3format.Q3ConfigCheckpointConsent)
	c.followersAcquire = true
	observed := observeEVMShard(t, c, c.roots...)
	run := openBackfillFollower(t, c, observed)
	crossing := crossIntoTheNextEpoch(t, run)
	duty := vrDutyOf(t, run.follower.cm)
	require.Equal(t, storage.DutyBackfilling, duty.State, "the gap across the switch keeps the duty outstanding: %s", duty.Detail)

	// The anchor itself leaves replay work. Keep state responses blocked until a source has committed past the anchor, and keep accepting
	// responses until replay actually reaches the successor epoch's ordinary blocks.
	run.blocked.Store(true)
	require.Eventually(t, func() bool {
		epoch, round := c.roots[0].cm.blockStore().CommittedPosition()
		return epoch == 3 && round >= crossing.anchor+6
	}, 30*time.Second, 20*time.Millisecond, "the chain commits ordinary blocks past epoch 3's anchor")
	run.follower.cm.SetSuffixSources(suffixClusterSource{roots: c.roots[1:]})
	run.blocked.Store(false)
	require.Eventually(t, func() bool {
		st := run.follower.cm.CheckpointStatus()
		return st.Backfill != nil && st.Backfill.ReplayedEpoch == 3 && st.Backfill.Replayed > crossing.anchor
	}, 2*backfillRetryMax+30*time.Second, 20*time.Millisecond, "a successor block past the anchor is reconstructed")
	run.blocked.Store(true)
	require.Eventually(t, func() bool {
		st := run.follower.cm.CheckpointStatus()
		return st.Backfill != nil && st.Backfill.Complete() && vrDutyOf(t, run.follower.cm).State == storage.DutyReconstructed
	}, 120*time.Second, 50*time.Millisecond, "the gap across the switch is reconstructed and consumed, and the VR duty is reconstructed")

	st := run.follower.cm.CheckpointStatus()
	require.EqualValues(t, 3, st.Epoch)
	below := run.jumpedFrom(t)
	require.Equal(t, below+1, st.Backfill.From, "the range starts in epoch 2, at the round after the last block the follower executed")
	require.Greater(t, st.Backfill.To, crossing.anchor, "and ends in epoch 3")
	require.Empty(t, st.BackfillAttempt)
	require.Nil(t, vrDutyOf(t, run.follower.cm).Missing)

	store := run.follower.cm.blockStore()
	replay, err := store.SuffixReplay()
	require.NoError(t, err)
	require.EqualValues(t, 2, replay.BelowEpoch)
	require.Equal(t, below, replay.Below)
	require.EqualValues(t, 3, replay.ToEpoch)
	require.Nil(t, replay.Pending)
	tail := storage.UnverifiedReplay{FromEpoch: 2, FromRound: crossing.sealed + 1, ToEpoch: 2, ToRound: crossing.anchor}
	require.Equal(t, []storage.UnverifiedReplay{tail}, replay.Tails, "epoch 2's tail after S_2 is the one part left out")
	require.Contains(t, st.Replay.FrozenTails, tail, "and it is frozen: the observer consumed S_2")

	// Epoch 2's part is the committed chain from the gap to exactly S_2, and epoch 3's starts at the child of its anchor.
	old, err := store.ObservationHistory(2, below+1, 2, crossing.anchor, storage.MaxReplayInputs)
	require.NoError(t, err)
	require.NotEmpty(t, old)
	require.Equal(t, below, old[0].ParentRound)
	sealedAt := slices.IndexFunc(old, func(o storage.ObservationInput) bool { return o.RootRound == crossing.sealed })
	require.GreaterOrEqual(t, sealedAt, 0, "S_2 is in the observer's history")
	for i := 1; i <= sealedAt; i++ {
		require.Equal(t, old[i-1].RootRound, old[i].ParentRound, "epoch 2's part links round %d to its parent", old[i].RootRound)
	}
	entered, err := store.ObservationHistory(3, crossing.anchor+1, 3, st.Backfill.To, storage.MaxReplayInputs)
	require.NoError(t, err)
	require.NotEmpty(t, entered)
	require.Equal(t, crossing.anchor, entered[0].ParentRound, "epoch 3's part starts at the child of its anchor")
	for i := 1; i < len(entered); i++ {
		require.Equal(t, entered[i-1].RootRound, entered[i].ParentRound, "epoch 3's part links round %d to its parent", entered[i].RootRound)
	}
	require.False(t, run.signed.Load(), "a checkpoint follower signs no consensus message")
}

// The follower can reconstruct a jump within epoch 2 from its certified head. Extending that replay across the switch requires epoch 3's
// verified activation. Until it has that evidence for backfill, the crossing stays outstanding and the VR duty remains backfilling.
func TestCheckpointFollowerKeepsAGapAcrossAnUnverifiedActivationOutstanding(t *testing.T) {
	c := newGenesisRulesClusterOf(t, q3format.Q3ConfigCheckpointConsent)
	c.followersAcquire = true
	observed := observeEVMShard(t, c, c.roots...)
	run := openBackfillFollower(t, c, observed)
	leaveBackfillGapInEpochTwo(t, run)
	run.blocked.Store(true)

	// Consume the independently certified epoch-2 jump before the switch can name crossing work.
	cm := run.follower.cm
	source := &flakySource{suffixClusterSource: suffixClusterSource{roots: c.roots[1:]}}
	cm.SetSuffixSources(source)
	var oldReplay *storage.SuffixBackfillStatus
	require.Eventually(t, func() bool {
		backfill := cm.blockStore().SuffixBackfill()
		if backfill == nil || backfill.ToEpoch != 2 || !backfill.Complete() {
			return false
		}
		oldReplay = backfill
		return true
	}, 2*backfillRetryMax+30*time.Second, 20*time.Millisecond, "the observer consumed the epoch-2 replay")

	cm.setBackfillActivation(func(epoch uint64) (q3format.Entry, bool) {
		if epoch == 3 {
			return q3format.Entry{}, false
		}
		return cm.q3Activated(epoch)
	})
	switchBackfillClusterToEpochThree(t, c)
	reference := c.roots[0].cm
	activation, ok := reference.q3Activated(3)
	require.True(t, ok)
	anchor := activation.Start() - 1

	refuseThrough := func(after uint64) uint64 {
		require.Eventually(t, func() bool {
			epoch, round := reference.blockStore().CommittedPosition()
			return epoch == 3 && round >= after+6
		}, 60*time.Second, 20*time.Millisecond, "the chain commits further ordinary blocks in epoch 3")
		run.blocked.Store(false)
		var refused uint64
		require.Eventually(t, func() bool {
			backfill := cm.blockStore().SuffixBackfill()
			if backfill == nil || backfill.ToEpoch != 3 || backfill.To <= after ||
				!strings.Contains(cm.backfillAttempt(), errCrossingUnverified.Error()) {
				return false
			}
			refused = backfill.To
			return true
		}, 60*time.Second, 20*time.Millisecond, "the follower extends the gap and refuses the unverified crossing")
		run.blocked.Store(true)
		return refused
	}
	firstRefused := refuseThrough(anchor)
	refuseThrough(firstRefused)

	backfill := cm.blockStore().SuffixBackfill()
	require.NotNil(t, backfill)
	require.False(t, backfill.Complete())
	require.Equal(t, oldReplay.From, backfill.From, "the gap still starts at the original jump")
	require.EqualValues(t, 2, backfill.ReplayedEpoch)
	duty := vrDutyOf(t, cm)
	require.Equal(t, storage.DutyBackfilling, duty.State, "the VR duty stays outstanding: %s", duty.Detail)
	require.NotNil(t, duty.Missing)
	require.EqualValues(t, 2, duty.Missing.FromEpoch)
	require.GreaterOrEqual(t, duty.Missing.From, oldReplay.Consumed+1)
	require.EqualValues(t, 3, duty.Missing.ToEpoch)
	require.Greater(t, duty.Missing.To, anchor)
	for _, ask := range source.asks() {
		require.EqualValues(t, 2, ask.toEpoch, "no request enters the successor epoch")
	}
	replay, err := cm.blockStore().SuffixReplay()
	require.NoError(t, err)
	require.NotNil(t, replay)
	require.EqualValues(t, 2, replay.ToEpoch, "only epoch-2 observations were staged")
	if replay.Pending != nil {
		require.EqualValues(t, 2, replay.Pending.ToEpoch, "no successor observations are pending")
	}
	require.Empty(t, replay.Tails, "no crossing was recorded")

	// Restore the activation and keep accepting state until replay has actually reached epoch 3.
	cm.setBackfillActivation(nil)
	run.blocked.Store(false)
	require.Eventually(t, func() bool {
		backfill := cm.blockStore().SuffixBackfill()
		return backfill != nil && backfill.ReplayedEpoch == 3 && backfill.Replayed > anchor
	}, 2*backfillRetryMax+30*time.Second, 20*time.Millisecond, "replay reaches the successor epoch")
	run.blocked.Store(true)
	require.Eventually(t, func() bool {
		st := cm.CheckpointStatus()
		return st.Backfill != nil && st.Backfill.Complete() && vrDutyOf(t, run.follower.cm).State == storage.DutyReconstructed
	}, 120*time.Second, 50*time.Millisecond, "with the activation held the range is reconstructed")
}

// votingFollower is a checkpoint-started root with signer custody and its gate on, observing the EVM shard and reconstructing from its peers,
// in a cluster that also observes it: a returning validator that votes in the chain it follows.
type votingFollower struct {
	rc           *returningCustody
	source       *flakySource
	acks         func() []storage.ObservationID
	holdAfterCut func(uint64)
	// beforeRelease is called with the jump count of the cut off root, just before it is reachable again
	beforeRelease func(jumps uint64)
	// stopObserver ends the stand-in for the registry's observer, for a test that decides itself when duties are derived
	stopObserver func()
}

// replayWait bounds a wait for a checkpoint-started root's gate to open, or for what it signs then: its catch-up may pass over rounds, and the
// sources may have to be asked again for them.
const replayWait = 2*backfillRetryMax + 60*time.Second

func startVotingFollower(t *testing.T) *votingFollower {
	t.Helper()
	v := &votingFollower{}
	v.rc = startReturningCustody(t, v.replaysJumps(t))
	require.NoError(t, v.rc.journal.SetGate(true, v.rc.generation))
	require.Eventually(t, func() bool { return v.rc.fresh.cm.CheckpointVoting().Voting }, replayWait, 20*time.Millisecond)
	return v
}

// replaysJumps wires the returning root as the registry coordinator and a list of sources do: the rounds a jump passes over, the one of its first
// catch-up included, are reconstructed and consumed. Without it the voting gate stays closed from the first jump on.
func (v *votingFollower) replaysJumps(t *testing.T) custodyHooks {
	var key basetypes.PartitionShardID
	return custodyHooks{
		cluster: func(c *rulesCluster) { key = observeEVMShard(t, c, c.roots...) },
		fresh: func(c *rulesCluster, fresh *rulesRoot) {
			fresh.cm.blockStore().SetObservedShard(key)
			v.source = &flakySource{suffixClusterSource: suffixClusterSource{roots: slices.Clone(c.roots)}}
			fresh.cm.SetSuffixSources(v.source)
			v.stopObserver, v.acks = drainObservationsRecording(t, fresh.cm)
			t.Cleanup(v.stopObserver)
		},
	}
}

// jump cuts the root off while the chain commits past it and releases it: it is handed a peer's head, and the gap that install records is
// returned. It keeps following consensus from there, committing by the certificates it receives.
func (v *votingFollower) jump(t *testing.T) *storage.CheckpointReplayGap {
	t.Helper()
	fresh, reference := v.rc.fresh, v.rc.c.roots[0]
	jumps, at := v.cutAndRelease(t)
	if !assert.Eventually(t, func() bool { return fresh.cm.CheckpointStatus().RecoveryJumps > jumps }, 60*time.Second, 20*time.Millisecond,
		"the released root is handed a peer's head") {
		epoch, round := fresh.cm.blockStore().CommittedPosition()
		refEpoch, refRound := reference.cm.blockStore().CommittedPosition()
		st := fresh.cm.CheckpointStatus()
		t.Fatalf("no jump: the root stands at (%d,%d) from %d, the reference at (%d,%d); status epoch %d round %d contiguous %d jumps %d",
			epoch, round, at, refEpoch, refRound, st.Epoch, st.Round, st.ContiguousRound, st.RecoveryJumps)
	}
	gap := fresh.cm.blockStore().CheckpointReplayGap()
	require.NotNil(t, gap)
	return gap
}

// cutAndRelease returns the pre-release jump count and committed round.
// A test that interrupts installation can wait for its own hook instead.
func (v *votingFollower) cutAndRelease(t *testing.T) (uint64, uint64) {
	t.Helper()
	const missedRounds = 10
	fresh, reference := v.rc.fresh, v.rc.c.roots[0]
	v.rc.cut.Store(true)
	defer v.rc.cut.Store(false)

	// A lagging follower can already be hundreds of rounds behind at the cut.
	// Let it take the queued deliveries before reopening the link, so a reply
	// to its next poll does not sit behind the old proposals.
	inbox := fresh.cm.net.(*skewedConn).box
	cutRound := reference.cm.CurrentRound()
	if v.holdAfterCut != nil {
		v.holdAfterCut(cutRound + missedRounds)
	}
	require.Eventually(t, func() bool {
		inbox.mu.Lock()
		// The loop takes the origin on receipt, including for the message
		// already removed from the FIFO but still waiting on the channel.
		drained := len(inbox.origins) == 0
		inbox.mu.Unlock()
		if !drained {
			return false
		}
		head := reference.cm.blockStore().CommittedRound()
		behind := fresh.cm.blockStore().CommittedRound()
		return head >= max(cutRound, behind)+missedRounds
	}, replayWait, 10*time.Millisecond,
		"the follower drains its inbox and three incumbents commit at least %d rounds beyond the cut at round %d and the isolated root", missedRounds, cutRound)

	// Any install from an already queued response belongs to the pre-release state.
	jumps := fresh.cm.CheckpointStatus().RecoveryJumps
	_, at := fresh.cm.blockStore().CommittedPosition()
	if v.beforeRelease != nil {
		v.beforeRelease(jumps)
	}
	v.rc.cut.Store(false)
	return jumps, at
}

// atTheHead reports whether the root's VR duty is reconstructed and its observer has consumed its committed head.
func (v *votingFollower) atTheHead(t *testing.T) bool {
	store := v.rc.fresh.cm.blockStore()
	epoch, round := store.CommittedPosition()
	cursor, err := store.ObservationCursor()
	if err != nil || !cursor.Set || cursor.ID.Epoch != epoch || cursor.ID.Round < round {
		return false
	}
	return vrDutyOf(t, v.rc.fresh.cm).State == storage.DutyReconstructed
}

// requireWholeHistory checks the observer's history is the committed chain from the gap's start to its cursor, every round linked to its
// certified parent: nothing the root committed while it was gated, and nothing the jump passed over, is missing.
func (v *votingFollower) requireWholeHistory(t *testing.T, gap *storage.CheckpointReplayGap) {
	t.Helper()
	store := v.rc.fresh.cm.blockStore()
	cursor, err := store.ObservationCursor()
	require.NoError(t, err)
	history, err := store.ObservationHistory(gap.BelowEpoch, gap.Below+1, cursor.ID.Epoch, cursor.ID.Round, storage.MaxReplayInputs)
	require.NoError(t, err)
	require.NotEmpty(t, history)
	require.Equal(t, gap.Below, history[0].ParentRound, "the history continues from the round the root stood at when it jumped")
	for i := 1; i < len(history); i++ {
		require.Equal(t, history[i-1].RootRound, history[i].ParentRound, "round %d is linked to its parent", history[i].RootRound)
	}
	require.Equal(t, cursor.ID.Round, history[len(history)-1].RootRound)
}

// Review round 5 confirmation: a checkpoint-started root that votes is handed a peer's head once and then keeps following and voting,
// committing by consensus with no further install. The rounds it commits meanwhile are queued behind the gate, the jump's range is
// reconstructed, and the gate opens: its VR duty ends reconstructed and its observer at the head. Owing those rounds instead would extend the
// gap with every commit and leave the duty backfilling for good.
func TestACheckpointVoterReconstructsAJumpWhileItKeepsVoting(t *testing.T) {
	v := startVotingFollower(t)
	// The sources answer only once the root has committed past the jump's head by consensus: the order a remote source makes likely, and
	// the one that left the gate shut for good when those commits were owed.
	v.source.fail.Store(true)
	gap := v.jump(t)
	require.Eventually(t, func() bool {
		_, round := v.rc.fresh.cm.blockStore().CommittedPosition()
		return round > gap.Round+5
	}, 60*time.Second, 20*time.Millisecond, "the root commits past the jump's head while its range is not reconstructed")
	v.source.fail.Store(false)
	signed, _ := v.rc.log.snapshot()
	require.Eventually(t, func() bool { return v.atTheHead(t) }, 2*backfillRetryMax+60*time.Second, 50*time.Millisecond,
		"the voting root's duty is reconstructed and its observer reaches the head without another install")
	require.Eventually(t, func() bool { n, _ := v.rc.log.snapshot(); return n > signed }, replayWait, 20*time.Millisecond,
		"the root keeps voting after the jump")
	st := v.rc.fresh.cm.CheckpointStatus()
	require.NotNil(t, st.Backfill)
	require.True(t, st.Backfill.Complete(), "the jump's range is reconstructed: %+v", st.Backfill)
	after := v.rc.fresh.cm.blockStore().CheckpointReplayGap()
	require.Equal(t, gap.Below, after.Below)
	require.Equal(t, gap.Round, after.Round, "the rounds committed in order above the jump's head were queued, not owed")
	v.requireWholeHistory(t, gap)
	_, conflicts := v.rc.log.snapshot()
	require.Empty(t, conflicts)
}

// Let the requested round commit, then keep the next votes in flight while
// the checkpoint voter catches up. A timeout can skip a round, so use the
// committed head rather than the number of the next vote.
func (c *rulesCluster) holdAfterCommit(round uint64) func() {
	release := c.net.holdVotes(c.t, func(_ peer.ID, _ *abdrc.VoteMsg) bool {
		return c.roots[0].cm.blockStore().CommittedRound() >= round
	})
	c.t.Cleanup(release)
	return release
}

// The live run's sequence: the first jump is reconstructed, the observer consumes
// live across the switch, and a second jump in epoch 3 has to be reconstructed
// even if the sources have evicted every observation through the live cursor.
// The cursor is backed by the held-back queue, not merely the root's head.
func TestACheckpointVoterReconstructsASecondJumpAfterItsObserverCrossedTheSwitch(t *testing.T) {
	v := startVotingFollower(t)
	c, fresh := v.rc.c, v.rc.fresh
	var release func()
	v.holdAfterCut = func(round uint64) { release = c.holdAfterCommit(round) }
	gap := v.jump(t)
	require.EqualValues(t, 2, gap.BelowEpoch)
	require.Eventually(t, func() bool { return v.atTheHead(t) }, 2*backfillRetryMax+60*time.Second, 50*time.Millisecond,
		"the first jump is reconstructed and the observer reaches the head")
	release()

	signers := map[string]abcrypto.Signer{}
	for _, r := range c.roots {
		signers[r.node.PeerConf.ID.String()] = r.node.Signer
	}
	// Give the shard request room to commit without letting the incumbents
	// run ahead while the returning voter processes the same block.
	release = c.holdAfterCommit(c.roots[0].cm.CurrentRound() + 6)
	c.certifyShard()
	require.NoError(t, c.handoff(func() abdrc.HandoffApprovalMsg {
		// The plan's activation floor comes from the first root's head.
		// Keep it still until every voter can propose from that head.
		if release == nil {
			release = c.holdAfterCommit(0)
		}
		defer func() {
			release()
			release = nil
		}()
		head := c.roots[0].cm.blockStore().CommittedRound()
		c.all(60*time.Second, "all voters reach the planning head", func(r *rulesRoot) bool {
			return r.cm.blockStore().CommittedRound() >= head
		})
		// Certification can itself cause a jump. Finish its replay before
		// taking the sources offline for the live crossing into epoch 3.
		require.Eventually(t, func() bool {
			return v.atTheHead(t) && fresh.cm.CheckpointVoting().Voting
		}, replayWait, 20*time.Millisecond, "the observer is current and the voter is ready for the handoff")
		v.source.fail.Store(true)
		return c.planNext(signers)
	}))
	c.all(60*time.Second, "every root, the custody root included, installs epoch 3", func(r *rulesRoot) bool { return r.cm.InstalledRootEpoch() == 3 })
	store := fresh.cm.blockStore()
	require.Eventually(t, func() bool {
		cur, err := store.ObservationCursor()
		return err == nil && cur.Set && cur.ID.Epoch == 3
	}, 60*time.Second, 20*time.Millisecond, "the observer consumes past S_2 into epoch 3")
	crossing, err := fresh.cm.suffixCrossings(suffixRange{fromEpoch: 2, from: 1, toEpoch: 3, to: 1})
	require.NoError(t, err)
	require.Len(t, crossing, 1)
	// Before the second jump, from the acknowledgements themselves (staging can write positions at or below the cursor straight into the
	// retained history, so the history read after the replay cannot show what the observer acknowledged): the observer acknowledged S_2
	// before anything of epoch 3, and what it acknowledged from the first gap's start through a fixed cursor is exactly the history there,
	// every round linked to its parent. So the cursor that later stands in epoch 3 passed S_2 by acknowledging it.
	fixed, err := store.ObservationCursor()
	require.NoError(t, err)
	require.EqualValues(t, 3, fixed.ID.Epoch)
	replay, err := store.SuffixReplay()
	require.NoError(t, err)
	require.EqualValues(t, 3, replay.ToEpoch, "the live consumed coverage crosses the switch")
	require.GreaterOrEqual(t, replay.To, fixed.ID.Round)
	var acked []storage.ObservationID
	require.Eventually(t, func() bool {
		acked = v.acks()
		return slices.Contains(acked, fixed.ID)
	}, 10*time.Second, 10*time.Millisecond, "the recorder catches up with the cursor")
	acked = acked[:slices.Index(acked, fixed.ID)+1]
	sealedAt, firstOfEpoch3 := -1, -1
	for i, id := range acked {
		if id.Epoch == 2 && id.Round == crossing[0].sealed {
			sealedAt = i
		}
		if id.Epoch == 3 && firstOfEpoch3 < 0 {
			firstOfEpoch3 = i
		}
	}
	require.GreaterOrEqual(t, sealedAt, 0, "the observer acknowledged S_2 (2,%d) itself", crossing[0].sealed)
	require.GreaterOrEqual(t, firstOfEpoch3, 0)
	require.Less(t, sealedAt, firstOfEpoch3, "and before anything of epoch 3")
	var inGap []storage.ObservationID
	for _, id := range acked {
		if idBefore(storage.ObservationID{Epoch: gap.BelowEpoch, Round: gap.Below}, id) {
			inGap = append(inGap, id)
		}
	}
	before, err := store.ObservationHistory(gap.BelowEpoch, gap.Below+1, fixed.ID.Epoch, fixed.ID.Round, storage.MaxReplayInputs)
	require.NoError(t, err)
	beforeIDs := make([]storage.ObservationID, len(before))
	for i, o := range before {
		beforeIDs[i] = o.ID()
	}
	require.Equal(t, beforeIDs, inGap, "what the observer acknowledged from the first gap's start through the cursor is the retained history")
	requireLinkedAcrossTheSwitch(t, before, gap, crossing[0])

	// The sources have evicted the already consumed history. Every request
	// for it is refused, including any from the old epoch.
	v.source.floorRound.Store(fixed.ID.Round)
	v.source.floorEpoch.Store(fixed.ID.Epoch)
	priorAsks := len(v.source.asks())
	second := v.jump(t)
	require.Equal(t, gap.Below, second.Below, "the physical execution gap remains recorded")
	require.EqualValues(t, 3, second.RoundEpoch)
	v.source.fail.Store(false)
	require.Eventually(t, func() bool { return v.atTheHead(t) }, 2*backfillRetryMax+90*time.Second, 50*time.Millisecond,
		"the second jump is reconstructed without the evicted history: %+v %q", fresh.cm.CheckpointStatus().Backfill, fresh.cm.CheckpointStatus().BackfillAttempt)
	requests := v.source.asks()[priorAsks:]
	require.NotEmpty(t, requests)
	for _, asked := range requests {
		require.EqualValues(t, 3, asked.fromEpoch)
		require.Greater(t, asked.from, fixed.ID.Round, "no request for the consumed live bridge")
	}

	replay, err = store.SuffixReplay()
	require.NoError(t, err)
	require.EqualValues(t, 3, replay.ToEpoch, "the record crosses into epoch 3")
	require.Empty(t, replay.Tails, "the live epoch crossing needed no replayed tail")
	// What the observer consumed, the window it was not held back in included, is the committed chain: from the first gap's start to its
	// cursor every round is linked to its certified parent, except at the switch, where epoch 2's history reaches S_2 (and may go on into
	// the tail) and epoch 3's starts at the child of its anchor. No position is skipped, so the cursor that passed S_2 did see it.
	cursor, err := store.ObservationCursor()
	require.NoError(t, err)
	history, err := store.ObservationHistory(gap.BelowEpoch, gap.Below+1, cursor.ID.Epoch, cursor.ID.Round, storage.MaxReplayInputs)
	require.NoError(t, err)
	requireLinkedAcrossTheSwitch(t, history, gap, crossing[0])
	require.Equal(t, cursor.ID, history[len(history)-1].ID(), "and ends at the cursor")
	acks := v.acks()
	for i := 1; i < len(acks); i++ {
		require.True(t, idBefore(acks[i-1], acks[i]), "the observer consumed in position order: %v then %v", acks[i-1], acks[i])
	}
	_, conflicts := v.rc.log.snapshot()
	require.Empty(t, conflicts)
}

// requireLinkedAcrossTheSwitch checks a history from the gap's start is the committed chain across one epoch switch: every round linked to its
// parent within its epoch, S_e before anything of the next epoch, the old epoch's history ending at or before the anchor and the next one's
// starting at the anchor's child.
func requireLinkedAcrossTheSwitch(t *testing.T, history []storage.ObservationInput, gap *storage.CheckpointReplayGap, crossing suffixCrossing) {
	t.Helper()
	require.NotEmpty(t, history)
	require.Equal(t, gap.Below, history[0].ParentRound, "the history continues from the round the root stood at when it jumped")
	sealedSeen, crossed := false, false
	for i, o := range history {
		if o.RootEpoch == crossing.epoch && o.RootRound == crossing.sealed {
			sealedSeen = true
		}
		if i == 0 {
			continue
		}
		prev := history[i-1]
		if prev.RootEpoch == crossing.epoch && o.RootEpoch == crossing.epoch+1 {
			require.True(t, sealedSeen, "S_e is in the history before anything of the next epoch")
			require.LessOrEqual(t, prev.RootRound, crossing.anchor, "the old epoch's history ends at or before the anchor")
			require.Equal(t, crossing.anchor, o.ParentRound, "the next epoch's history starts at the child of its anchor")
			crossed = true
			continue
		}
		require.Equal(t, prev.RootEpoch, o.RootEpoch)
		require.Equal(t, prev.RootRound, o.ParentRound, "round %d is linked to its parent", o.RootRound)
	}
	require.True(t, crossed, "the history crosses the switch")
}

// The rounds a voting root commits past the gated queue's window are owed, and nothing installs a head that names them: the root's own worker
// names them from the store's anchor once the jump's range is staged. The root is cut off while the sources recover, so no install can be
// what reconstructs them.
func TestACheckpointVoterReconstructsTheRoundsOwedPastTheWindowWithoutAnInstall(t *testing.T) {
	prior := storage.GatedQueueWindow
	storage.GatedQueueWindow = 4
	t.Cleanup(func() { storage.GatedQueueWindow = prior })
	v := startVotingFollower(t)
	v.source.fail.Store(true)
	gap := v.jump(t)
	store := v.rc.fresh.cm.blockStore()
	require.Eventually(t, func() bool {
		owed := store.CheckpointReplayGap()
		head, err := store.ReplayGapHead()
		return err == nil && head != nil && owed.Round > gap.Round+2*storage.GatedQueueWindow
	}, 60*time.Second, 20*time.Millisecond, "the root keeps committing past the window and owes those rounds")

	v.rc.cut.Store(true)
	jumps := v.rc.fresh.cm.CheckpointStatus().RecoveryJumps
	v.source.fail.Store(false)
	require.Eventually(t, func() bool { return v.atTheHead(t) }, 2*backfillRetryMax+60*time.Second, 50*time.Millisecond,
		"the owed rounds are reconstructed and consumed while nothing installs a head")
	require.Equal(t, jumps, v.rc.fresh.cm.CheckpointStatus().RecoveryJumps, "no install named the range")
	v.requireWholeHistory(t, gap)
	v.rc.cut.Store(false)
}

// Only one worker reconstructs a store's gap: an item handed over while the worker runs replaces the work it has not started, and it never
// starts a second worker. Two of them would each record their own pending run over the other's and stage the same chunks forever (seen under
// load on the paging test, where installs arrive faster than a slow attempt finishes).
func TestAnItemHandedOverWhileTheWorkerRunsStartsNoSecondWorker(t *testing.T) {
	x := &ConsensusManager{}
	x.backfillRunning = true // a worker is reconstructing
	for i := range 3 {
		x.startBackfill(t.Context(), backfillItem{rng: suffixRange{fromEpoch: 2, from: 42, toEpoch: 2, to: 60 + uint64(i)}})
		require.True(t, x.backfillRunning, "the running worker stays the only one, after %d handovers", i+1)
	}
	require.EqualValues(t, 62, x.backfillWork.rng.to, "the newest item waits for the running worker")
}

// A checkpoint follower whose store records no gap - nothing was ever passed over, as when a custody root's recovery installs the round right
// above its own - asks for no reconstruction, and handing its install to the backfill must not fault the consensus loop that does it (CI on
// #1597: a nil gap was dereferenced on the recovery path of TestFirstUseCustodyKeyEnrollsIsElectedAndVotes). The other entry point, the
// store-named continuation, sees the same store and owes nothing either.
func TestACheckpointFollowerWithNoGapOwesNothing(t *testing.T) {
	x := &ConsensusManager{checkpointEntry: [32]byte{0x01}, log: testlogger.New(t)}
	x.storeRef.Store(&storage.BlockStore{})
	head := func(round uint64) *abdrc.CommittedBlock {
		return &abdrc.CommittedBlock{Block: &drctypes.BlockData{Epoch: 2, Round: round}}
	}
	for _, round := range []uint64{60, 61} {
		_, owed, err := x.suffixOwed(2, 60, head(round))
		require.NoError(t, err)
		require.False(t, owed, "an install at or right above this root's round passed nothing over")
		x.requestBackfill(t.Context(), 2, 60, head(round))
	}
	rng, owed, err := x.suffixOwed(2, 60, head(70))
	require.NoError(t, err)
	require.True(t, owed, "a jump whose gap the store could not record still owes the rounds it passed over")
	require.Equal(t, suffixRange{fromEpoch: 2, from: 61, toEpoch: 2, to: 70}, rng)
	x.continueBackfill(t.Context())
	_, owed, err = x.owedBackfill()
	require.NoError(t, err)
	require.False(t, owed)
	require.False(t, x.backfillRunning, "no worker was started")
}

// A reconstruction in flight when the follower switches epochs in process keeps going and finishes after the switch: the consensus context
// that named it ends at the switch, but the worker runs under the process's, so the fetch is not cancelled, nothing is left behind for an
// install to name again, and what it stages is judged against durable state the switch keeps. The VR duty then reaches Reconstructed.
func TestCheckpointFollowerBackfillInFlightSurvivesAnInProcessSwitch(t *testing.T) {
	c := newGenesisRulesClusterOf(t, q3format.Q3ConfigCheckpointConsent)
	c.followersAcquire = true
	observed := observeEVMShard(t, c, c.roots...)
	run := openBackfillFollower(t, c, observed)
	source := &blockingSource{suffixClusterSource: suffixClusterSource{roots: c.roots[1:]}, release: make(chan struct{})}
	t.Cleanup(source.letGo)
	run.follower.cm.SetSuffixSources(source)

	run.letTheChainRunPast(t, 6)
	require.Eventually(t, func() bool { return source.calls.Load() > 0 }, 60*time.Second, 20*time.Millisecond,
		"the worker is fetching the gap the jump left in epoch 2")
	gen := run.follower.cm.contextGen()

	signers := map[string]abcrypto.Signer{}
	for _, r := range c.roots {
		signers[r.node.PeerConf.ID.String()] = r.node.Signer
	}
	c.certifyShard()
	require.NoError(t, c.handoff(func() abdrc.HandoffApprovalMsg { return c.planNext(signers) }))
	c.all(60*time.Second, "the incumbents install epoch 3", func(r *rulesRoot) bool { return r.cm.InstalledRootEpoch() == 3 })
	require.Eventually(t, func() bool { return run.follower.cm.InstalledRootEpoch() == 3 }, 90*time.Second, 50*time.Millisecond,
		"the follower acquires epoch 3's activation from a peer and switches")
	require.Greater(t, run.follower.cm.contextGen(), gen, "the switch was in process: a new consensus context")
	require.False(t, source.canceled.Load(), "the fetch in flight was not cancelled with the old epoch's context")
	require.EqualValues(t, 1, source.calls.Load(), "the request in flight is the only one: nothing was retried or restarted by the switch")

	source.letGo()
	run.letTheChainRunPast(t, 6)
	run.holdTheHead(t)
	require.Eventually(t, func() bool {
		st := run.follower.cm.CheckpointStatus()
		return st.Backfill != nil && st.Backfill.Complete() && vrDutyOf(t, run.follower.cm).State == storage.DutyReconstructed
	}, 2*backfillRetryMax+90*time.Second, 50*time.Millisecond, "the gap is reconstructed and consumed after the switch")
	st := run.follower.cm.CheckpointStatus()
	require.EqualValues(t, 3, st.Epoch)
	require.Equal(t, run.h+1, st.Backfill.From)
	require.Empty(t, st.BackfillAttempt)
	require.False(t, run.signed.Load(), "a checkpoint follower signs no consensus message")
}

// A follower whose last jump stopped below the old epoch's sealed snapshot S_2, and which then switches by installing epoch 3's anchor with
// nothing else installed, never executed the rounds up to S_2: the anchor install owes them, and they are reconstructed - with no further
// install - before the VR duty is reconstructed. Without that, the observer went from the jump's head straight into epoch 3 and the duty
// called a run with a hole in it reconstructed (seen only under -race timing on ccb0d5289; cutting the follower off makes it deterministic).
func TestCheckpointFollowerOwesTheRoundsAnAnchorInstallPassesOver(t *testing.T) {
	c := newGenesisRulesClusterOf(t, q3format.Q3ConfigCheckpointConsent)
	c.followersAcquire = true
	observed := observeEVMShard(t, c, c.roots...)
	run := openBackfillFollower(t, c, observed)
	run.follower.cm.SetSuffixSources(suffixClusterSource{roots: c.roots[1:]})
	run.letTheChainRunPast(t, 6)
	run.holdTheHead(t) // no state reaches the follower from here on: only the activation it acquires moves it
	store := run.follower.cm.blockStore()
	_, stood := store.CommittedPosition()

	signers := map[string]abcrypto.Signer{}
	for _, r := range c.roots {
		signers[r.node.PeerConf.ID.String()] = r.node.Signer
	}
	c.certifyShard()
	require.NoError(t, c.handoff(func() abdrc.HandoffApprovalMsg { return c.planNext(signers) }))
	c.all(60*time.Second, "the incumbents install epoch 3", func(r *rulesRoot) bool { return r.cm.InstalledRootEpoch() == 3 })
	require.Eventually(t, func() bool { return run.follower.cm.InstalledRootEpoch() == 3 }, 90*time.Second, 50*time.Millisecond,
		"the follower acquires epoch 3's activation from a peer and installs its anchor")
	crossing, err := run.follower.cm.suffixCrossings(suffixRange{fromEpoch: 2, from: 1, toEpoch: 3, to: 1})
	require.NoError(t, err)
	sealed := crossing[0].sealed
	require.Less(t, stood, sealed, "the follower stood below S_2 when the anchor replaced its root")
	epoch, round := store.CommittedPosition()
	require.Equal(t, [2]uint64{3, crossing[0].anchor}, [2]uint64{epoch, round}, "and nothing but the anchor moved it")

	gap := store.CheckpointReplayGap()
	require.NotNil(t, gap)
	require.Equal(t, [2]uint64{2, sealed}, [2]uint64{gap.RoundEpoch, gap.Round}, "the anchor install owes the rounds up to S_2")
	require.Eventually(t, func() bool {
		st := run.follower.cm.CheckpointStatus()
		return st.Backfill != nil && st.Backfill.Complete() && st.Backfill.To == sealed &&
			vrDutyOf(t, run.follower.cm).State == storage.DutyReconstructed
	}, 2*backfillRetryMax+60*time.Second, 50*time.Millisecond, "the rounds up to S_2 are reconstructed and consumed with no further install")
	epoch, round = store.CommittedPosition()
	require.Equal(t, [2]uint64{3, crossing[0].anchor}, [2]uint64{epoch, round}, "no install named them")

	history, err := store.ObservationHistory(2, run.h+1, 2, sealed, storage.MaxReplayInputs)
	require.NoError(t, err)
	require.NotEmpty(t, history)
	require.Equal(t, run.h, history[0].ParentRound)
	for i := 1; i < len(history); i++ {
		require.Equal(t, history[i-1].RootRound, history[i].ParentRound, "round %d is linked to its parent", history[i].RootRound)
	}
	require.Equal(t, sealed, history[len(history)-1].RootRound, "the observer's epoch-2 history ends exactly at S_2")
	cursor, err := store.ObservationCursor()
	require.NoError(t, err)
	require.Equal(t, storage.ObservationID{Epoch: 2, Round: sealed}, storage.ObservationID{Epoch: cursor.ID.Epoch, Round: cursor.ID.Round})
	require.False(t, run.signed.Load(), "a checkpoint follower signs no consensus message")
}

// importEpochs are the boundaries the import test runs at.
var importEpochs = []uint64{3, 5}

// askedSource records the ranges a follower asks for and answers them from its source.
type askedSource struct {
	SuffixSource
	mu    sync.Mutex
	asked [][4]uint64
}

func (s *askedSource) SuffixObservations(ctx context.Context, fromEpoch, fromRound, toEpoch, toRound uint64) (storage.ReplayInputs, error) {
	s.mu.Lock()
	s.asked = append(s.asked, [4]uint64{fromEpoch, fromRound, toEpoch, toRound})
	s.mu.Unlock()
	return s.SuffixSource.SuffixObservations(ctx, fromEpoch, fromRound, toEpoch, toRound)
}

func (s *askedSource) ranges() [][4]uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.asked)
}

// Review Round 9 P1: a checkpoint import at a boundary past epoch 2 activates epochs 2..N in order on its fresh store, and each anchor after
// the first passes over an epoch the store never executed. That history is the archive's authenticated replay, so the import owes none of
// it: the gap stays empty and the archive's staged observations are consumed. The follower then follows from its boundary and reaches a
// reconstructed VR duty; a jump it makes to catch up with the chain owes only its own rounds after the boundary, and nothing it asks a source
// for reaches back into the archive's history. Before the fix, epoch 3's anchor already owed the whole of epoch 2 from the boundary.
func TestACheckpointImportPastEpochTwoOwesNoArchiveHistory(t *testing.T) {
	for _, through := range importEpochs {
		t.Run(fmt.Sprintf("an import at epoch %d", through), func(t *testing.T) {
			c := newGenesisRulesClusterOf(t, q3format.Q3ConfigCheckpointConsent)
			observed := observeEVMShard(t, c, c.roots...)
			reference := c.roots[0]
			c.run()
			require.True(t, c.commits(1, 4, 30*time.Second), "the chain commits its first ordinary blocks from its genesis base")
			require.NoError(t, c.handoff(func() abdrc.HandoffApprovalMsg { return c.plan(nil) }))
			c.all(30*time.Second, "the incumbents install epoch 2", func(r *rulesRoot) bool { return r.cm.InstalledRootEpoch() == 2 })
			signers := map[string]abcrypto.Signer{}
			for _, r := range c.roots {
				signers[r.node.PeerConf.ID.String()] = r.node.Signer
			}
			for e := uint64(3); e <= through; e++ {
				// the new epoch reissues the shard's certificate at its first commits: the next block extends that one
				require.True(t, c.commits(e-1, 4, 30*time.Second), "epoch %d commits its first blocks", e-1)
				c.certifyShard()
				require.NoError(t, c.handoff(func() abdrc.HandoffApprovalMsg { return c.planNext(signers) }))
				c.all(60*time.Second, fmt.Sprintf("the incumbents install epoch %d", e), func(r *rulesRoot) bool { return r.cm.InstalledRootEpoch() == e })
			}

			// the archive: every activation up to the boundary, the boundary's entry, and the history up to the boundary's sealed end
			var bundles []q3active.Bundle
			for e := uint64(2); e <= through; e++ {
				b, ok, err := reference.rt.StagedBundleAt(t.Context(), e)
				require.NoError(t, err)
				require.True(t, ok, "the reference serves epoch %d's activation", e)
				bundles = append(bundles, b)
			}
			entry, err := reference.cm.utbStore.Entry(through)
			require.NoError(t, err)
			entryID, err := entry.EntryID()
			require.NoError(t, err)
			sealed := bundles[len(bundles)-1].Snapshot.Block
			require.Equal(t, through-1, sealed.Epoch)
			archive, err := reference.cm.blockStore().ObservationHistory(1, 0, sealed.Epoch, sealed.Round, storage.MaxReplayInputs)
			require.NoError(t, err)
			require.NotEmpty(t, archive)
			last := archive[len(archive)-1]
			require.Equal(t, through-1, last.RootEpoch, "the archive's history reaches the boundary's epoch")

			follower := c.importFollowOnlyRoot(t, reference, bundles, entryID, func(db *storage.BoltDB) {
				staged, err := db.StageObservations(archive)
				require.NoError(t, err)
				require.Equal(t, len(archive), staged)
			})
			store := follower.cm.blockStore()
			require.Nil(t, store.CheckpointReplayGap(), "the import owes none of the archive's history")
			epoch, anchor := store.CommittedPosition()
			require.Equal(t, through, epoch)
			store.SetObservedShard(observed)
			asked := &askedSource{SuffixSource: suffixClusterSource{roots: c.roots[1:]}}
			follower.cm.SetSuffixSources(asked)

			var signed, held atomic.Bool
			id := follower.node.PeerConf.ID
			c.net.setFilter(func(from, to peer.ID, msg any) bool {
				if from == id {
					switch msg.(type) {
					case *abdrc.ProposalMsg, *abdrc.VoteMsg, *abdrc.TimeoutMsg, *abdrc.HandoffApprovalMsg, *abdrc.HandoffAbortApprovalMsg:
						signed.Store(true)
					}
				}
				_, state := msg.(*abdrc.StateMsg)
				return held.Load() && to == id && state
			})
			c.runRoot(follower)
			stopDrain, acks := drainObservationsRecording(t, follower.cm)
			t.Cleanup(func() { stopDrain(); follower.stop() })

			require.Eventually(t, func() bool {
				_, round := follower.cm.blockStore().CommittedPosition()
				return round > anchor+3
			}, 60*time.Second, 50*time.Millisecond, "the follower follows from its boundary")
			require.Eventually(t, func() bool {
				return slices.Contains(acks(), last.ID())
			}, 30*time.Second, 50*time.Millisecond, "the observer consumes the archive's history")
			// A follow-only root catches up with a running chain by jumps, each owing its own rounds: held at its last head, the rounds it owes
			// stop growing and the duty settles.
			held.Store(true)
			require.Eventually(t, func() bool {
				return vrDutyOf(t, follower.cm).State == storage.DutyReconstructed
			}, 2*backfillRetryMax+60*time.Second, 50*time.Millisecond, "the VR duty is reconstructed")
			if gap := follower.cm.blockStore().CheckpointReplayGap(); gap != nil {
				// a catch-up jump's own gap: it starts at or after the boundary's anchor, never in the archive's history
				require.Equal(t, through, gap.BelowEpoch, "a live jump owes only rounds after the boundary")
				require.GreaterOrEqual(t, gap.Below, anchor)
			}
			for _, r := range asked.ranges() {
				require.True(t, r[0] == through && r[1] > anchor, "the source is asked for %v, which reaches into the archive's history", r)
			}
			consumed := acks()
			for i := 1; i < len(consumed); i++ {
				prev, cur := consumed[i-1], consumed[i]
				require.True(t, cur.Epoch > prev.Epoch || cur.Epoch == prev.Epoch && cur.Round > prev.Round, "the observer consumes in order")
			}
			require.False(t, signed.Load(), "a checkpoint follower signs no consensus message")
		})
	}
}

// A checkpoint import interrupted between its steps leaves a store whose anchors up to the boundary passed over history the archive had not
// yet supplied, without owing it. Such a store never runs: it cannot later pose as a follower whose history is whole.
func TestAStoreWhoseCheckpointImportDidNotFinishNeverRuns(t *testing.T) {
	c := newGenesisRulesClusterOf(t, q3format.Q3ConfigCheckpointConsent)
	reference := c.roots[0]
	c.run()
	require.True(t, c.commits(1, 4, 30*time.Second), "the chain commits its first ordinary blocks from its genesis base")
	require.NoError(t, c.handoff(func() abdrc.HandoffApprovalMsg { return c.plan(nil) }))
	c.all(30*time.Second, "the incumbents install epoch 2", func(r *rulesRoot) bool { return r.cm.InstalledRootEpoch() == 2 })
	bundle, ok, err := reference.rt.StagedBundle(2)
	require.NoError(t, err)
	require.True(t, ok)
	entry, err := reference.cm.utbStore.Entry(2)
	require.NoError(t, err)
	entryID, err := entry.EntryID()
	require.NoError(t, err)

	c.importUnfinished = true
	follower := c.openFollowOnlyRoot(t, reference, bundle, entryID)
	require.ErrorIs(t, follower.cm.Run(t.Context()), storage.ErrCheckpointImportUnfinished)
	through, unfinished, err := follower.db.CheckpointImportPending()
	require.NoError(t, err)
	require.True(t, unfinished)
	require.EqualValues(t, 2, through)
}

// A root of the committee a follower knows. gone is one that cannot be reached any more.
type committeeSource struct {
	suffixClusterSource
	gone bool
}

func (s committeeSource) Connected() bool { return !s.gone }

// notARoot is a bootstrap peer that is connected and is no root.
type notARoot struct{ suffixAddress }

func (notARoot) IsRoot() bool { return false }

func (notARoot) Connected() bool { return true }

func (s committeeSource) SuffixObservations(ctx context.Context, fromEpoch, fromRound, toEpoch, toRound uint64) (storage.ReplayInputs, error) {
	if s.gone {
		return storage.ReplayInputs{}, fmt.Errorf("%w: connection refused", ErrSuffixSourceUnreachable)
	}
	return s.suffixClusterSource.SuffixObservations(ctx, fromEpoch, fromRound, toEpoch, toRound)
}

type suffixAddress struct{}

func (suffixAddress) Name() string { return "the operator's address" }

func (suffixAddress) SuffixObservations(context.Context, uint64, uint64, uint64, uint64) (storage.ReplayInputs, error) {
	return storage.ReplayInputs{}, ErrSuffixSourceUnreachable
}

func TestFailureListIsShort(t *testing.T) {
	require.Equal(t, "[a b]", failureList{"a", "b"}.String())
	require.Equal(t, "[a b c d] and 2 more", failureList{"a", "b", "c", "d", "e", "f"}.String())
}

// All roots a follower knew at its start are gone. It says so, and asks the roots of the committee it knows by then (#1815).
func TestCheckpointFollowerAsksTheRootsOfTheMoment(t *testing.T) {
	c := newGenesisRulesClusterOf(t, q3format.Q3ConfigCheckpointConsent)
	observed := observeEVMShard(t, c, c.roots...)
	run := openBackfillFollower(t, c, observed)
	var roots atomic.Pointer[[]SuffixSource]
	roots.Store(&[]SuffixSource{committeeSource{gone: true}, committeeSource{gone: true}, notARoot{}})
	run.follower.cm.SetSuffixPeers(func() []SuffixSource { return *roots.Load() })
	run.follower.cm.SetSuffixSources(suffixAddress{}) // an address of the operator's list, no longer in use either

	run.letTheChainRunPast(t, 8)
	require.Eventually(t, func() bool {
		return strings.Contains(run.follower.cm.CheckpointStatus().BackfillAttempt, "no source of the missed rounds is reachable: [the operator's address:")
	}, 60*time.Second, 20*time.Millisecond, "the operator's address is asked first")
	require.Equal(t, &SuffixSourcesStatus{Roots: 2, Configured: 1}, run.follower.cm.CheckpointStatus().BackfillSources)
	run.follower.cm.SetSuffixSources()
	require.NotEmpty(t, run.follower.cm.CheckpointStatus().BackfillSources.Problem)

	roots.Store(&[]SuffixSource{committeeSource{gone: true}, committeeSource{suffixClusterSource: suffixClusterSource{roots: c.roots[1:]}}})
	run.holdTheHead(t)
	require.Eventually(t, func() bool {
		st := run.follower.cm.CheckpointStatus()
		return st.Backfill != nil && st.Backfill.Complete()
	}, 60*time.Second, 20*time.Millisecond, "the follower reconstructs the rounds the jump passed over")
	require.Equal(t, &SuffixSourcesStatus{Roots: 2, Connected: 1}, run.follower.cm.CheckpointStatus().BackfillSources)
	require.Nil(t, c.roots[0].cm.CheckpointStatus().BackfillSources, "a root that did not start from a checkpoint needs none")
}
