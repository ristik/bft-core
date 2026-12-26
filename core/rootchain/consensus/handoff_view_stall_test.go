package consensus

import (
	"cmp"
	"crypto"
	"errors"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/core/epoch/rules/backoff"
	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	handoffview "github.com/unicitynetwork/bft-core/core/handoff/view"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/leader"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootrecords"
	"github.com/unicitynetwork/bft-go-base/types"
)

// viewIntents derives one intent, anchored at a block every root has committed.
type viewIntents struct {
	digest        [32]byte
	round, ucTime uint64
	// cold: the intent is not in memory; asked counts the calls that would then read it from the execution client
	cold  *atomic.Bool
	asked *atomic.Int32
}

func (v viewIntents) Intent(storage.VRIntentQuery) (storage.VRIntent, bool, error) {
	v.asked.Add(1)
	return storage.VRIntent{Digest: v.digest, AnchorRound: v.round, AnchorUCTime: v.ucTime}, true, nil
}

func (v viewIntents) IntentCached(storage.VRIntentQuery) (storage.VRIntent, bool, error) {
	if v.cold.Load() {
		return storage.VRIntent{}, false, errors.New("not read yet")
	}
	return storage.VRIntent{Digest: v.digest, AnchorRound: v.round, AnchorUCTime: v.ucTime}, true, nil
}

// viewCluster is four roots in epoch 2, in the governed leader order, whose committed state got a validator-registry state by hand. All that
// follows from it is the executor's, and every vote and timeout is signed by the safety module of its root.
type viewCluster struct {
	*aheadCluster
	intents viewIntents
	qc      *rctypes.QuorumCert
	tc      *rctypes.TimeoutCert
	round   uint64
}

type noWitnesses struct{}

func (noWitnesses) Witness([32]byte) ([]byte, error) { return nil, errors.New("not used") }

var fourRoots = []int{0, 1, 2, 3}

func (c *viewCluster) services(cm *ConsensusManager) {
	c.t.Helper()
	cm.SetPosServices(&storage.PosServices{Deployment: storage.PosDeployment{RootNetwork: 5}, Authority: noAuthority{}, Witnesses: noWitnesses{},
		Registry: &storage.VRServices{Deployment: rootregistry.Deployment{RootNetwork: 5, StandingConsent: true}, Intents: c.intents}})
	require.NoError(c.t, cm.EnableVRHandoff(&handoffview.LeaderState{},
		func(uint64, *storage.ExecutedBlock, *rctypes.QuorumCert) ([][]byte, error) { return nil, nil }))
}

// level gives the stopped roots the newest certificate any of them has, with the blocks below it.
func (c *viewCluster) level() *rctypes.QuorumCert {
	c.t.Helper()
	c.stop()
	best := c.roots[0]
	for _, r := range c.roots {
		c.open(r)
		if r.cm.blockStore().GetHighQc().GetRound() > best.cm.blockStore().GetHighQc().GetRound() {
			best = r
		}
	}
	state, err := best.cm.blockStore().GetState()
	require.NoError(c.t, err)
	high := best.cm.blockStore().GetHighQc()
	slices.SortFunc(state.Pending, func(a, b *rctypes.BlockData) int { return cmp.Compare(a.Round, b.Round) })
	for i, r := range c.roots {
		for _, b := range append([]*rctypes.BlockData{state.CommittedHead.Block}, state.Pending...) {
			if b.Round > high.GetRound() {
				continue
			}
			if _, err := r.cm.blockStore().Block(b.Round); err != nil && b.Round > r.cm.blockStore().CommittedRound() {
				c.learn(b.Qc, i)
				c.add(b, i)
			}
		}
		c.learn(high, i)
	}
	return high
}

func (c *viewCluster) ordinary(n int) {
	c.t.Helper()
	for range n {
		b := c.block(c.round, c.qc, rctypes.Payload{})
		c.add(b, fourRoots...)
		c.qc, c.tc = c.certify(b, c.tc, fourRoots...), nil
		c.learn(c.qc, fourRoots...)
		c.round++
	}
}

func newViewCluster(t *testing.T, level uint8) *viewCluster {
	t.Helper()
	c := &viewCluster{aheadCluster: &aheadCluster{rulesCluster: newRulesClusterWith(t, q3format.Q3ConfigDerived, nil, false,
		func(c *rulesCluster) { c.localTimeout = time.Second })}}
	c.run()
	require.NoError(t, c.handoff(func() abdrc.HandoffApprovalMsg { return c.plan(nil) }))
	c.all(60*time.Second, "every root is in epoch 2", func(r *rulesRoot) bool { return r.cm.InstalledRootEpoch() == 2 })
	require.True(t, c.commits(2, 40, 60*time.Second))
	c.qc = c.level()
	c.net.setFilter(func(_, _ peer.ID, _ any) bool { return true })
	voted := uint64(0)
	for _, r := range c.roots {
		n, err := r.cm.safety.storage.GetHighestVotedRound()
		require.NoError(t, err)
		voted = max(voted, n)
	}
	for c.round = c.qc.GetRound() + 1; c.round <= voted; c.round++ { // rounds the stop interrupted
		c.tc = c.timeout(c.round, c.tc, fourRoots...)
	}
	c.ordinary(4)

	b := c.block(c.round, c.qc, rctypes.Payload{})
	c.add(b, fourRoots...)
	c.intents = viewIntents{digest: [32]byte{0x71}, round: c.round, ucTime: types.NewTimestamp() - 100_000, cold: new(atomic.Bool), asked: new(atomic.Int32)}
	s := rootregistry.GenesisRootState(2, 4)
	s.Backoff.Level = level
	raw, err := s.Encode()
	require.NoError(t, err)
	for _, r := range c.roots {
		executed, err := r.cm.blockStore().Block(c.round)
		require.NoError(t, err)
		control := *executed.ShardState.Control
		control.VR, control.Pos = raw, rootrecords.NewState(2, c.round).Bytes()
		executed.ShardState.Control = &control
		tree, _, err := executed.ShardState.UnicityTree(crypto.SHA256)
		require.NoError(t, err)
		executed.RootHash = tree.RootHash()
		c.services(r.cm)
	}
	c.qc, c.tc = c.certify(b, c.tc, fourRoots...), nil
	c.learn(c.qc, fourRoots...)
	c.round++
	c.ordinary(6)
	for _, r := range c.roots {
		require.Zero(t, r.view(t))
	}
	return c
}

// view is the last view a root has committed.
func (r *rulesRoot) view(t *testing.T) uint64 {
	o, on, err := r.cm.blockStore().CommittedVROpening()
	require.NoError(t, err)
	require.True(t, on)
	return o.State.Backoff.LastView
}

// firstView orders the first view in the next round for which ok holds, by hand, and returns the round. No root knows its certificate as
// commit yet, but all know that it is certified.
func (c *viewCluster) firstView(ok func(round uint64) bool) uint64 {
	c.t.Helper()
	for !ok(c.round) {
		c.ordinary(1)
	}
	b := c.block(c.round, c.qc, rctypes.Payload{PosControls: []rctypes.PosControl{{Registry: true, Network: 5, OrderingEpoch: 2, OrderingRound: c.round,
		Op: rctypes.OpHandoffView, View: &rctypes.ViewContext{IntentDigest: c.intents.digest, View: 1}}}})
	c.add(b, fourRoots...)
	c.qc, c.tc = c.certify(b, c.tc, fourRoots...), nil
	c.learn(c.qc, fourRoots...)
	c.round++
	return b.Round
}

// follow runs the roots until each has committed the given view and 60 more rounds. It returns the longest standstill of the slowest root, in
// rounds. Every view has to be proposed right after a certified round, on a certificate that commits.
func (c *viewCluster) follow(view uint64) (longest uint64) {
	t := c.t
	t.Helper()
	c.net.setFilter(func(_, _ peer.ID, msg any) bool {
		if p, ok := msg.(*abdrc.ProposalMsg); ok {
			if v, has := storage.HandoffViewOf(p.Block); has && (p.Block.Round != p.Block.Qc.GetRound()+1 || p.Block.Qc.GetCommitRound() == 0) {
				t.Errorf("round %d orders view %d on round %d, whose certificate commits round %d", p.Block.Round, v.View, p.Block.Qc.GetRound(), p.Block.Qc.GetCommitRound())
			}
		}
		return false
	})
	least := func() uint64 {
		n := c.roots[0].cm.blockStore().CommittedRound()
		for _, r := range c.roots {
			n = min(n, r.cm.blockStore().CommittedRound())
		}
		return n
	}
	last, from, target := least(), c.roots[0].cm.pacemaker.GetCurrentRound(), uint64(0)
	require.Eventually(t, func() bool {
		n, round := least(), c.roots[0].cm.pacemaker.GetCurrentRound()
		longest = max(longest, round-from)
		if n != last {
			last, from = n, round
		}
		if target == 0 && !slices.ContainsFunc(c.roots, func(r *rulesRoot) bool { return r.view(t) < view }) {
			target = n + 60
		}
		return target != 0 && n >= target
	}, 3*time.Minute, 5*time.Millisecond)
	t.Logf("longest standstill: %d rounds", longest)
	return longest
}

// maxViewStandstill is far above what an offline root costs, and below the wait for the next recovery run of the root that is needed.
const maxViewStandstill = 100

// Two online roots know the commit of the first view. The third does not: it holds a certificate of a higher round, on another branch, and is
// cut off until the others may order the next view. It must not take its own recovery run, up to 1,024 rounds later, to go on.
func TestViewOfLeadersAheadDoesNotStopTheChain(t *testing.T) {
	c := newViewCluster(t, 0)
	order, ok := c.roots[0].cm.leaderSelector.(*leader.EpochReputation)
	require.True(t, ok)
	// the leader of round s+2 collects the votes of round s+1 and goes offline later, the lagging root leads the round after that
	s := c.firstView(func(s uint64) bool {
		run := s + 5
		for !order.RecoveryRunStart(run) {
			run++
		}
		return c.leaderOf(s+2) != c.leaderOf(s+3) && c.leaderOf(s+4) != c.leaderOf(s+2) && c.leaderOf(run+3*leader.RecoverySpacing) == c.leaderOf(s+3)
	})
	c.offline, c.lagging = c.leaderOf(s+2), c.leaderOf(s+3)
	online := slices.DeleteFunc(slices.Clone(fourRoots), func(i int) bool { return i == c.offline })
	ahead := slices.DeleteFunc(slices.Clone(fourRoots), func(i int) bool { return i == c.lagging })
	opened := c.qc
	b := c.block(s+1, opened, rctypes.Payload{})
	c.add(b, fourRoots...)
	commit := c.certify(b, nil, ahead...)
	tc := c.timeout(s+2, c.timeout(s+1, nil, online...), online...)
	c.learn(commit, ahead...) // the proposal of round s+2, which carries it, was late and never reached the lagging root
	b = c.block(s+3, opened, rctypes.Payload{})
	c.add(b, fourRoots...)
	c.learn(c.certify(b, tc, online...), online...)
	for _, i := range ahead {
		require.EqualValues(t, 1, c.roots[i].view(t))
	}
	lag := c.roots[c.lagging]
	require.Zero(t, lag.view(t))

	id := lag.cm.id
	c.net.setFilter(func(from, to peer.ID, _ any) bool { return from != to && (from == id || to == id) })
	c.roots = slices.Delete(slices.Clone(c.roots), c.offline, c.offline+1) // offline: it never runs
	c.run()
	wait, _ := backoff.ViewResidenceWaitMillis(0, 1, 4)
	time.Sleep(time.Duration(wait)*time.Millisecond + time.Second)
	require.Less(t, c.follow(2), uint64(maxViewStandstill))
}

// Every root has committed the first view. One is offline, another restarts just before the others may order the next view, and has to wait
// for the whole time again. The chain has to go on meanwhile.
func TestViewDuringTheWaitOfARestartedRootDoesNotStopTheChain(t *testing.T) {
	const level = 1
	c := newViewCluster(t, level)
	c.firstView(func(uint64) bool { return true })
	c.ordinary(3)
	c.net.setFilter(nil)
	c.roots = c.roots[:3] // the fourth is offline
	c.run()
	wait, _ := backoff.ViewResidenceWaitMillis(level, 1, 4)
	time.Sleep(time.Duration(wait)*time.Millisecond - time.Second)
	r := c.roots[2]
	require.EqualValues(t, 1, r.view(t))
	r.stop()
	c.open(r)
	c.services(r.cm)
	c.runRoot(r)
	require.Less(t, c.follow(2), uint64(maxViewStandstill))
}

// A leader tries its own view only when the intent over the parent is in memory: the trial would read it from the execution client.
func TestALeaderDoesNotWaitForTheIntentOfItsOwnView(t *testing.T) {
	c := newViewCluster(t, 0)
	x := c.roots[0].cm
	o, on, err := x.blockStore().CommittedVROpening()
	require.NoError(t, err)
	require.True(t, on)
	x.vr.opening = func() (storage.VROpening, bool, error) { return o, true, nil } // known at the committed state, not yet at the parent
	now := time.Now()
	x.residence = &vrResidence{base: now, clock: func() time.Time { return now }}
	x.residence.observe(o, now)
	now = now.Add(time.Hour)
	propose := func() []rctypes.PosControl {
		b := c.block(c.round, c.qc, rctypes.Payload{})
		x.orderHandoffView(t.Context(), b)
		return b.Payload.PosControls
	}
	c.intents.asked.Store(0)
	c.intents.cold.Store(true)
	require.Empty(t, propose())
	require.Zero(t, c.intents.asked.Load(), "the trial waits for the execution client")
	c.intents.cold.Store(false)
	require.Len(t, propose(), 1, "the view is ordered once the intent is known")
	require.NotZero(t, c.intents.asked.Load())

	// the same for the request of possession proofs, which only networks without standing consent order
	x.VRServices().Deployment.StandingConsent = false
	request := func() { x.orderPoPRequest(t.Context(), c.block(c.round, c.qc, rctypes.Payload{})) }
	c.intents.asked.Store(0)
	c.intents.cold.Store(true)
	request()
	require.Zero(t, c.intents.asked.Load(), "the trial waits for the execution client")
	c.intents.cold.Store(false)
	request()
	require.NotZero(t, c.intents.asked.Load(), "the request is tried once the intent is known")
}
