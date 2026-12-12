package consensus

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"

	q3format "github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
)

// sealLag holds back the 2-chain that seals epoch's handoff record H until past H's activation round. From the proposal that orders H, the
// votes of every other round above it are dropped up to the round after the activation: no two consecutive rounds are certified, so nothing
// commits, and the timeouts move the rounds on. The 2-chain that finally commits H's branch seals it at a round at or past the activation, so
// the old epoch's sealed end lies at or past the next epoch's anchor round and the two epochs' round numbers overlap. Leaders that withhold
// every other proposal, which the tolerated share of faulty validators can be, produce the same shape.
type sealLag struct {
	epoch               uint64
	ordered, activation atomic.Uint64
	dropped             atomic.Int64
}

func (l *sealLag) drop(msg any) bool {
	switch m := msg.(type) {
	case *abdrc.ProposalMsg:
		if m.Block == nil || m.Block.Epoch != l.epoch || m.Block.Payload == nil {
			return false
		}
		for _, raw := range m.Block.Payload.HandoffRecords {
			r, err := storage.DecodeOrderedHandoffRecord(raw)
			if err == nil && r.Kind == "commit" && r.Epoch == l.epoch && m.Block.Round > l.ordered.Load() {
				l.activation.Store(r.ActivationRound)
				l.ordered.Store(m.Block.Round)
			}
		}
	case *abdrc.VoteMsg:
		ordered, activation := l.ordered.Load(), l.activation.Load()
		if m.VoteInfo == nil || m.VoteInfo.Epoch != l.epoch || ordered == 0 {
			return false
		}
		if round := m.VoteInfo.RoundNumber; round > ordered && round <= activation+1 && (round-ordered)%2 == 1 {
			l.dropped.Add(1)
			return true
		}
	}
	return false
}

// epochGatedSource answers the chunks of epochs below from at once and holds the rest until released: a reconstruction can then be stopped
// exactly between an old epoch's part and the entered epoch's.
type epochGatedSource struct {
	suffixClusterSource
	from    uint64
	release chan struct{}
	once    sync.Once
}

func (s *epochGatedSource) SuffixObservations(ctx context.Context, fromEpoch, fromRound, toEpoch, toRound uint64) (storage.ReplayInputs, error) {
	if fromEpoch >= s.from {
		select {
		case <-s.release:
		case <-ctx.Done():
			return storage.ReplayInputs{}, ctx.Err()
		}
	}
	return s.suffixClusterSource.SuffixObservations(ctx, fromEpoch, fromRound, toEpoch, toRound)
}

func (s *epochGatedSource) letGo() { s.once.Do(func() { close(s.release) }) }

// Sol round 5, P1 (3): the old epoch's sealed end can lie at or past the next epoch's anchor round. A handoff record H fixes its activation
// round when it is ordered, and the 2-chain that seals it can come any number of suffix rounds later; the live switch resets the pacemaker at
// max(high QC, anchor) and runs on. A follower carried over such a switch has to reconstruct across it: positions are (epoch, round), and
// nothing may compare the two epochs' rounds. Before the fix the crossing was refused on every attempt (the activation's start was required
// to be above the seal), and the duty stayed backfilling for good.
//
// The follower jumps in epoch 2; the switch to epoch 3 is overlapped (S_2 at or past epoch 3's anchor round); the follower reconstructs
// epoch 2's part up to S_2 and its observer consumes it; the follower restarts there, with the record and the cursor at S_2 and epoch 3's
// part owed from an anchor below S_2's round; a second, ordinary switch to epoch 4 follows; then the whole range is reconstructed across
// both switches, consumed in position order, and the duty is reconstructed.
func TestCheckpointFollowerReconstructsAcrossAnOverlappedSwitchAndTheNext(t *testing.T) {
	c := newGenesisRulesClusterOf(t, q3format.Q3ConfigCheckpointConsent)
	c.followersAcquire = true
	observed := observeEVMShard(t, c, c.roots...)
	run, firstAcks := openBackfillFollowerRecording(t, c, observed)
	run.letTheChainRunPast(t, 6)
	require.Eventually(t, func() bool {
		st := run.follower.cm.CheckpointStatus()
		return st.Backfill != nil && st.BackfillAttempt != ""
	}, 30*time.Second, 20*time.Millisecond, "the jump in epoch 2 leaves a gap no source reconstructs")
	gap := run.follower.cm.blockStore().CheckpointReplayGap()
	require.NotNil(t, gap)
	require.EqualValues(t, 2, gap.BelowEpoch)

	signers := map[string]abcrypto.Signer{}
	for _, r := range c.roots {
		signers[r.node.PeerConf.ID.String()] = r.node.Signer
	}
	// the overlapped switch: H's seal lags past its activation round
	lag := &sealLag{epoch: 2}
	prior := c.net.getFilter()
	c.net.setFilter(func(from, to peer.ID, msg any) bool { return lag.drop(msg) || (prior != nil && prior(from, to, msg)) })
	c.certifyShard()
	require.NoError(t, c.handoff(func() abdrc.HandoffApprovalMsg { return c.planNext(signers) }))
	c.all(120*time.Second, "the incumbents install epoch 3 across the overlapped switch", func(r *rulesRoot) bool { return r.cm.InstalledRootEpoch() == 3 })
	c.net.setFilter(prior)
	require.Positive(t, lag.dropped.Load(), "votes were held back between H and its activation")
	require.Eventually(t, func() bool { return run.follower.cm.InstalledRootEpoch() == 3 }, 90*time.Second, 50*time.Millisecond,
		"the follower acquires epoch 3's activation from a peer and switches")
	overlapped, err := run.follower.cm.suffixCrossings(suffixRange{fromEpoch: 2, from: 1, toEpoch: 3, to: 1})
	require.NoError(t, err, "the overlapped crossing is authenticated and resolved")
	require.Len(t, overlapped, 1)
	s2 := overlapped[0]
	require.Greater(t, s2.sealed, s2.anchor, "the overlap: S_2 at (2,%d) lies at or past epoch 3's anchor round %d", s2.sealed, s2.anchor)
	require.Greater(t, s2.sealed, gap.Below, "the gap starts before S_2: the range crosses it")

	// Epoch 2's part is reconstructed and consumed; epoch 3's waits.
	source := &epochGatedSource{suffixClusterSource: suffixClusterSource{roots: c.roots[1:]}, from: 3, release: make(chan struct{})}
	t.Cleanup(source.letGo)
	run.follower.cm.SetSuffixSources(source)
	run.letTheChainRunPast(t, 6)
	store := run.follower.cm.blockStore()
	sealedAt := storage.ObservationID{Epoch: 2, Round: s2.sealed}
	require.Eventually(t, func() bool {
		rec, err := store.SuffixReplay()
		if err != nil || rec == nil || rec.BelowEpoch != 2 || rec.Below != gap.Below || rec.ToEpoch != 2 || rec.To != s2.sealed {
			return false
		}
		cur, err := store.ObservationCursor()
		return err == nil && cur.Set && cur.ID.Epoch == sealedAt.Epoch && cur.ID.Round == sealedAt.Round
	}, 2*backfillRetryMax+60*time.Second, 20*time.Millisecond, "epoch 2's part is reconstructed up to S_2 and the observer consumes it")
	require.Equal(t, storage.DutyBackfilling, vrDutyOf(t, run.follower.cm).State, "epoch 3's part is still owed")

	// The restart in the overlap window: the cursor and the record stand at S_2, and epoch 3's part is owed from its anchor, a round below
	// S_2's.
	run.stopDrain()
	stop := run.follower.stop
	run.follower.stop = func() {}
	stop()
	c.open(run.follower)
	run.follower.cm.blockStore().SetObservedShard(observed)
	run.follower.cm.SetSuffixSources(source)
	c.runRoot(run.follower)
	stopDrain, secondAcks := drainObservationsRecording(t, run.follower.cm)
	run.stopDrain = stopDrain
	t.Cleanup(stopDrain)
	store = run.follower.cm.blockStore()
	cur, err := store.ObservationCursor()
	require.NoError(t, err)
	require.Equal(t, []uint64{sealedAt.Epoch, sealedAt.Round}, []uint64{cur.ID.Epoch, cur.ID.Round}, "the restarted observer stands at S_2")
	require.EqualValues(t, 3, run.follower.cm.InstalledRootEpoch())

	// The second switch, an ordinary one, while epoch 3's part is still owed. The follower is cut off from its peers' state across it, so the
	// switch is one more crossing inside its gap: it installs epoch 4's anchor over the rest of epoch 3, and then jumps in epoch 4.
	run.blocked.Store(true)
	c.certifyShard()
	require.NoError(t, c.handoff(func() abdrc.HandoffApprovalMsg { return c.planNext(signers) }))
	c.all(90*time.Second, "the incumbents install epoch 4", func(r *rulesRoot) bool { return r.cm.InstalledRootEpoch() == 4 })
	var firstOfEpoch4 uint64
	require.Eventually(t, func() bool {
		epoch, round := c.roots[0].cm.blockStore().CommittedPosition()
		if epoch == 4 && firstOfEpoch4 == 0 {
			firstOfEpoch4 = round
		}
		return epoch == 4 && round > firstOfEpoch4+8
	}, 60*time.Second, 20*time.Millisecond, "the chain commits in epoch 4")
	require.EqualValues(t, 3, run.follower.cm.InstalledRootEpoch(), "the follower is still in epoch 3")
	run.blocked.Store(false)
	require.Eventually(t, func() bool { return run.follower.cm.InstalledRootEpoch() == 4 }, 90*time.Second, 50*time.Millisecond,
		"the follower switches to epoch 4")
	crossings, err := run.follower.cm.suffixCrossings(suffixRange{fromEpoch: 2, from: 1, toEpoch: 4, to: 1})
	require.NoError(t, err)
	require.Len(t, crossings, 2)
	require.Equal(t, s2, crossings[0])
	s3 := crossings[1]
	require.Eventually(t, func() bool {
		g := store.CheckpointReplayGap()
		if g == nil {
			return false
		}
		return g.RoundEpoch == 4
	}, 60*time.Second, 20*time.Millisecond, "the follower's gap reaches into epoch 4")
	gapNow := store.CheckpointReplayGap()
	require.Equal(t, []uint64{gap.BelowEpoch, gap.Below}, []uint64{gapNow.BelowEpoch, gapNow.Below}, "the gap still starts where it started")

	// The rest is reconstructed across both switches and consumed.
	source.letGo()
	run.holdTheHead(t)
	require.Eventually(t, func() bool {
		st := run.follower.cm.CheckpointStatus()
		return st.Backfill != nil && st.Backfill.Complete() && vrDutyOf(t, run.follower.cm).State == storage.DutyReconstructed
	}, 2*backfillRetryMax+120*time.Second, 50*time.Millisecond, "the gap across both switches is reconstructed and consumed: %+v %q",
		run.follower.cm.CheckpointStatus().Backfill, run.follower.cm.CheckpointStatus().BackfillAttempt)

	st := run.follower.cm.CheckpointStatus()
	require.EqualValues(t, 4, st.Epoch)
	require.Equal(t, gap.Below+1, st.Backfill.From)
	require.Empty(t, st.BackfillAttempt)
	duty := vrDutyOf(t, run.follower.cm)
	require.Nil(t, duty.Missing)
	replay, err := store.SuffixReplay()
	require.NoError(t, err)
	require.Equal(t, []uint64{2, gap.Below, 4}, []uint64{replay.BelowEpoch, replay.Below, replay.ToEpoch}, "one run from the gap into epoch 4")
	require.Nil(t, replay.Pending)
	overlapTail := storage.OutgoingTail(2, s2.sealed, s2.anchor+1)
	require.True(t, overlapTail.Empty(), "the overlapped crossing leaves no round of epoch 2 out")
	require.ElementsMatch(t, []storage.UnverifiedReplay{overlapTail, storage.OutgoingTail(3, s3.sealed, s3.anchor+1)}, replay.Tails)

	// The history from the gap's start to the cursor is the committed chain across both switches, and the observer consumed it in position
	// order, each sealed end before anything of the next epoch. The drain stops first, so the cursor and the recorded acknowledgements are
	// read at one point: an acknowledgement is durable a moment before the recorder appends it.
	run.stopDrain()
	cur, err = store.ObservationCursor()
	require.NoError(t, err)
	history, err := store.ObservationHistory(gap.BelowEpoch, gap.Below+1, cur.ID.Epoch, cur.ID.Round, storage.MaxReplayInputs)
	require.NoError(t, err)
	require.Equal(t, cur.ID, history[len(history)-1].ID())
	requireLinkedAcrossSwitches(t, history, gap.Below, s2, s3)
	acks := append(firstAcks(), secondAcks()...)
	for i := 1; i < len(acks); i++ {
		require.True(t, idBefore(acks[i-1], acks[i]), "the observer consumed in position order: %v then %v", acks[i-1], acks[i])
	}
	var inGap []storage.ObservationID
	for _, id := range acks {
		if idBefore(storage.ObservationID{Epoch: gap.BelowEpoch, Round: gap.Below}, id) && !idBefore(cur.ID, id) {
			inGap = append(inGap, id)
		}
	}
	historyIDs := make([]storage.ObservationID, len(history))
	for i, o := range history {
		historyIDs[i] = o.ID()
	}
	require.Equal(t, historyIDs, inGap, "what the observer acknowledged from the gap's start through the cursor is the history")
	require.False(t, run.signed.Load(), "a checkpoint follower signs no consensus message")
}

// requireLinkedAcrossSwitches checks a history from the round after below is the committed chain across the given switches: every round
// linked to its parent within its epoch, each old epoch's part ending exactly at its sealed end, and each entered epoch's part starting at the
// child of its anchor. Nothing compares rounds of different epochs.
func requireLinkedAcrossSwitches(t *testing.T, history []storage.ObservationInput, below uint64, crossings ...suffixCrossing) {
	t.Helper()
	require.NotEmpty(t, history)
	require.Equal(t, below, history[0].ParentRound)
	crossed := 0
	for i := 1; i < len(history); i++ {
		prev, o := history[i-1], history[i]
		if o.RootEpoch == prev.RootEpoch {
			require.Equal(t, prev.RootRound, o.ParentRound, "(%d,%d) is linked to its parent", o.RootEpoch, o.RootRound)
			continue
		}
		require.Less(t, crossed, len(crossings), "an epoch switch the history makes is one of the crossings")
		c := crossings[crossed]
		require.Equal(t, c.epoch, prev.RootEpoch)
		require.Equal(t, c.epoch+1, o.RootEpoch)
		require.Equal(t, c.sealed, prev.RootRound, "epoch %d's part ends at its sealed end", c.epoch)
		require.Equal(t, c.anchor, o.ParentRound, "epoch %d's part starts at the child of its anchor", o.RootEpoch)
		crossed++
	}
	require.Equal(t, len(crossings), crossed, "the history crosses every switch")
}
