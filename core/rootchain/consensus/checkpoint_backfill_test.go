package consensus

import (
	"fmt"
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

func (s suffixClusterSource) SuffixObservations(fromEpoch, fromRound, toEpoch, toRound uint64) (storage.ReplayInputs, error) {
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
}

func (s *flakySource) SuffixObservations(fromEpoch, fromRound, toEpoch, toRound uint64) (storage.ReplayInputs, error) {
	if s.fail.Load() {
		return storage.ReplayInputs{}, fmt.Errorf("%w: the source is not answering", storage.ErrObservationHistory)
	}
	return s.suffixClusterSource.SuffixObservations(fromEpoch, fromRound, toEpoch, toRound)
}

// drainObservations consumes the follower's queue as the validator registry's coordinator does: in commit order, acknowledging each entry.
// Without it nothing advances the observer's cursor, and the reconstruction of a jump could never be called consumed.
func drainObservations(t *testing.T, cm *ConsensusManager) func() {
	t.Helper()
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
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
			}
		}
	}()
	return func() { close(stop); <-done }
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
	stopDrain := drainObservations(t, follower.cm)
	t.Cleanup(func() { stopDrain(); follower.stop() })
	return &backfillRun{cluster: c, follower: follower, key: observed, blocked: &blocked, signed: &signed, h: start, stopDrain: stopDrain}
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
		return st.Backfill != nil && st.Backfill.Complete() && st.Backfill.To > failed.Backfill.To
	}, 60*time.Second, 20*time.Millisecond, "the range the failed attempt owed is reconstructed and consumed")
	st := run.follower.cm.CheckpointStatus()
	require.Empty(t, st.BackfillAttempt)
	require.Equal(t, run.h+1, st.Backfill.From, "the reconstruction still starts at the first unexecuted round")
	// The rounds the failed attempt owed were answered from certificates on the retry, and the record no longer stops below them: the range
	// the follower owes is the whole gap again, reconstructed to the head the last jump installed.
	require.Equal(t, run.h+1, st.Backfill.From, "the reconstruction still starts at the first unexecuted round")
	require.Greater(t, st.Backfill.To, failed.Backfill.To, "the record reached past the head the failed attempt installed")
	require.EqualValues(t, st.Backfill.To, st.Backfill.Replayed)

	// The rounds the retry covered were kept, including those the observer's cursor had already passed while no source answered for them:
	// a record that claims them is only honest if the store holds them.
	history, err := run.follower.cm.blockStore().ObservationHistory(1, failed.Backfill.Replayed+1, st.Epoch, st.Backfill.To, storage.MaxReplayInputs)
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

// Without a source that can prove the range, the follower advances exactly as it did before: the jump is installed, the gap is reported by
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

func (suffixWrongRange) SuffixObservations(fromEpoch, fromRound, toEpoch, toRound uint64) (storage.ReplayInputs, error) {
	set := storage.ReplayInputs{Epoch: toEpoch, Round: toRound + 1}
	for round := fromRound + 1; round <= toRound+1; round++ {
		set.Inputs = append(set.Inputs, storage.ObservationInput{RootEpoch: fromEpoch, RootRound: round, ParentRound: round - 1,
			BlockHash: [32]byte{byte(round)}, StateRoot: [32]byte{byte(round), 0xaa}})
	}
	return set, nil
}
