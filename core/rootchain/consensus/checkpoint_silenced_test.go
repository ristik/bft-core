package consensus

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/leader"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-go-base/types"
)

// released records the messages one root sent, each once however many receivers it had.
type released struct {
	mu        sync.Mutex
	seen      map[any]bool
	proposals map[uint64][]*abdrc.ProposalMsg
	votes     map[uint64][]*abdrc.VoteMsg
	timeouts  map[uint64][]*abdrc.TimeoutMsg
}

func newReleased() *released {
	return &released{seen: map[any]bool{}, proposals: map[uint64][]*abdrc.ProposalMsg{}, votes: map[uint64][]*abdrc.VoteMsg{}, timeouts: map[uint64][]*abdrc.TimeoutMsg{}}
}

func (r *released) note(msg any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.seen[msg] {
		return
	}
	switch m := msg.(type) {
	case *abdrc.ProposalMsg:
		r.proposals[m.Block.Round] = append(r.proposals[m.Block.Round], m)
	case *abdrc.VoteMsg:
		r.votes[m.VoteInfo.RoundNumber] = append(r.votes[m.VoteInfo.RoundNumber], m)
	case *abdrc.TimeoutMsg:
		r.timeouts[m.Timeout.Round] = append(r.timeouts[m.Timeout.Round], m)
	default:
		return
	}
	r.seen[msg] = true
}

// counts is how many distinct proposals, votes and timeouts the root released in round.
func (r *released) counts(round uint64) [3]int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return [3]int{len(r.proposals[round]), len(r.votes[round]), len(r.timeouts[round])}
}

// voted is in how many rounds the root voted.
func (r *released) voted() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.votes)
}

// ledIn reports whether the root proposed in one of the rounds from start up to, not including, end.
func (r *released) ledIn(start, end uint64) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for round := range r.proposals {
		if start <= round && round < end {
			return true
		}
	}
	return false
}

// record adds a recorder of id's messages to the cluster's filter.
func (c *rulesCluster) record(id peer.ID) *released {
	r := newReleased()
	base := c.net.getFilter()
	c.net.setFilter(func(from, to peer.ID, msg any) bool {
		if from == id {
			r.note(msg)
		}
		return base != nil && base(from, to, msg)
	})
	return r
}

// alwaysLeader makes the root under test the leader of every round.
type alwaysLeader struct{ id peer.ID }

func (l alwaysLeader) GetLeaderForRound(uint64) (peer.ID, error)                       { return l.id, nil }
func (alwaysLeader) Update(*drctypes.QuorumCert, uint64, leader.BlockLoader) error     { return nil }
func (alwaysLeader) UpdateWithTrustBase(trustBase types.RootTrustBase, _ uint64) error { return nil }

// silencedRig is a checkpoint-started voting root whose cluster has stopped: the test drives its handlers as the loop would, and decides when
// and with what result the duties of the committed head are derived.
type silencedRig struct {
	t      *testing.T
	ctx    context.Context
	x      *ConsensusManager
	forger *clusterForger
	out    *released
	hold   chan struct{}
	result error
}

// awaitIdle waits for a derivation in progress to end.
func awaitIdle(t *testing.T, d *dutyDeriver) {
	t.Helper()
	require.Eventually(t, func() bool {
		d.mu.Lock()
		defer d.mu.Unlock()
		return !d.running
	}, 10*time.Second, 5*time.Millisecond)
}

func newSilencedRig(t *testing.T) *silencedRig {
	v := startVotingFollower(t)
	forger := newClusterForger(t, v)
	x := v.rc.fresh.cm
	v.rc.c.stop()
	r := &silencedRig{t: t, ctx: t.Context(), x: x, forger: forger, out: v.rc.c.record(x.id)}
	require.NoError(t, x.startContext(r.ctx))
	t.Cleanup(x.pacemaker.Stop)
	x.leaderSelector = alwaysLeader{x.id}
	// The observer derives an incomplete report again whenever it has acknowledged a round, and the certificates handled here commit rounds.
	v.stopObserver()
	awaitIdle(t, x.duties)
	x.duties.wait, x.duties.recheck = time.Millisecond, time.Hour
	x.duties.derive = func() (dutyResult, bool) {
		x.duties.mu.Lock()
		hold := r.hold
		x.duties.mu.Unlock()
		<-hold
		at, err := x.duties.head()
		return dutyResult{at: at, err: r.result, t: time.Now()}, err == nil
	}
	r.withhold()
	return r
}

// withhold forgets the report of the committed head and holds the next derivation.
func (r *silencedRig) withhold() {
	d := r.x.duties
	d.mu.Lock()
	defer d.mu.Unlock()
	require.False(r.t, d.running)
	d.last.Store(nil)
	d.waited, r.hold = dutyPos{}, make(chan struct{})
	select {
	case <-d.ready:
	default:
	}
}

// derived lets the held derivation finish with err and waits for its signal, which it leaves for the caller to take.
func (r *silencedRig) derived(err error) {
	r.t.Helper()
	r.result = err
	close(r.hold)
	require.Eventually(r.t, func() bool {
		r.x.duties.mu.Lock()
		defer r.x.duties.mu.Unlock()
		return !r.x.duties.running && len(r.x.duties.ready) == 1
	}, 5*time.Second, time.Millisecond, "the finished derivation signals the loop")
}

// signal leaves the loop a duty signal as a derivation does: one that is still pending is enough.
func (r *silencedRig) signal() {
	select {
	case r.x.duties.ready <- struct{}{}:
	default:
	}
}

// loopTurn is the loop's handling of the duty signal, if there is one.
func (r *silencedRig) loopTurn() {
	select {
	case <-r.x.dutiesReady():
		r.x.resumeSilenced(r.ctx)
	default:
	}
}

// enterRound enters the next round by the incumbents' timeout certificate, so nothing was signed in it.
func (r *silencedRig) enterRound() uint64 {
	r.t.Helper()
	require.True(r.t, r.x.processTC(r.ctx, r.forger.tc(r.x.pacemaker.GetCurrentRound(), r.x.blockStore().GetHighQc())))
	return r.x.pacemaker.GetCurrentRound()
}

// proposalOf is leader's own proposal of the current round, over the high QC, with nothing in it.
func (r *silencedRig) proposalOf(leader string) *abdrc.ProposalMsg {
	r.t.Helper()
	qc := r.x.blockStore().GetHighQc()
	parent, err := r.x.blockStore().Block(qc.GetRound())
	require.NoError(r.t, err)
	m := &abdrc.ProposalMsg{Block: &drctypes.BlockData{Version: parent.BlockData.Version, Author: leader, Round: r.x.pacemaker.GetCurrentRound(),
		Epoch: parent.BlockData.Epoch, Timestamp: max(types.NewTimestamp(), parent.BlockData.Timestamp+1),
		Payload: &drctypes.Payload{Version: parent.BlockData.Payload.Version}, Qc: qc}, LastRoundTc: r.x.pacemaker.LastRoundTC()}
	require.NoError(r.t, m.Sign(r.forger.signers[leader]))
	return m
}

// The first round of an epoch asks every root to propose, before it is known who leads. A root that does not lead it holds both that request
// and its vote for the leader's proposal when its duties complete, and the vote must go out.
func TestCheckpointRootVotesInAFirstRoundItDoesNotLead(t *testing.T) {
	r := newSilencedRig(t)
	x := r.x
	round := r.enterRound()
	other, err := peer.Decode(r.forger.member(0))
	require.NoError(t, err)
	x.leaderSelector = alwaysLeader{other}
	x.processNewRoundEvent(r.ctx) // as beginContext does on every root
	require.NoError(t, x.onProposalMsg(r.ctx, r.proposalOf(other.String())))
	require.Equal(t, [3]int{}, r.out.counts(round), "the gate is closed")
	r.derived(nil)
	r.loopTurn()
	require.Equal(t, [3]int{0, 1, 0}, r.out.counts(round))

	// a timeout still goes before both
	round = r.enterRound()
	r.withhold()
	x.processNewRoundEvent(r.ctx)
	require.NoError(t, x.onProposalMsg(r.ctx, r.proposalOf(other.String())))
	x.onLocalTimeout(r.ctx)
	r.derived(nil)
	r.loopTurn()
	require.Equal(t, [3]int{0, 0, 1}, r.out.counts(round))
}

func TestCheckpointRootTakesUpItsRoundWhenDutiesComplete(t *testing.T) {
	r := newSilencedRig(t)
	x := r.x
	notReady := errors.New("vr: backfilling")

	// the certificate is there, the duties are not: nothing is proposed until they are, then exactly one proposal goes out
	round := r.enterRound()
	x.processNewRoundEvent(r.ctx)
	require.Equal(t, [3]int{}, r.out.counts(round), "the gate is closed")
	r.loopTurn()
	require.Equal(t, [3]int{}, r.out.counts(round), "no report, no attempt")
	r.derived(nil)
	r.loopTurn()
	require.Equal(t, [3]int{1, 0, 0}, r.out.counts(round), "the proposal goes out in the same round")
	for range 3 { // further triggers in the round propose nothing more
		r.signal()
		r.loopTurn()
		x.processNewRoundEvent(r.ctx)
	}
	require.Equal(t, [3]int{1, 0, 0}, r.out.counts(round))

	// the vote for the executed proposal is held back and taken up in the same way
	r.withhold()
	proposal := r.out.proposals[round][0]
	require.NoError(t, x.onProposalMsg(r.ctx, proposal))
	require.Equal(t, [3]int{1, 0, 0}, r.out.counts(round), "executed, not voted")
	r.derived(pendingApplication{storage.DutyRange{From: 1, To: 1}}) // enough for ordinary consensus, as without the delay
	r.loopTurn()
	require.Equal(t, [3]int{1, 1, 0}, r.out.counts(round))
	for range 3 {
		r.signal()
		r.loopTurn()
	}
	require.Equal(t, [3]int{1, 1, 0}, r.out.counts(round), "one vote")

	// a report that leaves the gate closed releases nothing and keeps the attempt for the report that opens it
	round = r.enterRound()
	r.withhold()
	x.processNewRoundEvent(r.ctx)
	r.derived(notReady)
	r.loopTurn()
	require.Equal(t, [3]int{}, r.out.counts(round))
	r.result = nil
	x.duties.request(true) // the observer advanced
	require.Eventually(t, func() bool { return len(x.duties.ready) == 1 }, 5*time.Second, time.Millisecond)
	r.loopTurn()
	require.Equal(t, [3]int{1, 0, 0}, r.out.counts(round))

	// the report completes just before the round ends, and the loop sees the end of the round first: the round is owed nothing any more
	round = r.enterRound()
	r.withhold()
	x.processNewRoundEvent(r.ctx)
	r.derived(nil)
	next := r.enterRound()
	r.loopTurn()
	require.Equal(t, [3]int{}, r.out.counts(round))
	require.Equal(t, [3]int{}, r.out.counts(next), "a held proposal does not move to another round")
	x.processNewRoundEvent(r.ctx)
	require.Equal(t, [3]int{1, 0, 0}, r.out.counts(next), "the next round's own trigger proposes as always")

	// the round ends without a report: the report that arrives after it releases nothing
	round = r.enterRound()
	r.withhold()
	x.processNewRoundEvent(r.ctx)
	next = r.enterRound()
	r.derived(nil)
	r.loopTurn()
	require.Equal(t, [3]int{}, r.out.counts(round))
	require.Equal(t, [3]int{}, r.out.counts(next))

	// the round times out while the gate is closed: the timeout vote is what is still owed, not the proposal
	round = r.enterRound()
	r.withhold()
	x.processNewRoundEvent(r.ctx)
	x.onLocalTimeout(r.ctx)
	require.Equal(t, [3]int{}, r.out.counts(round))
	r.derived(nil)
	r.loopTurn()
	require.Equal(t, [3]int{0, 0, 1}, r.out.counts(round))
	r.signal()
	r.loopTurn()
	require.Equal(t, [3]int{0, 0, 1}, r.out.counts(round))

	// a vote held back before this root timed the round out is not cast after it
	round = r.enterRound()
	x.processNewRoundEvent(r.ctx)
	r.withhold()
	require.NoError(t, x.onProposalMsg(r.ctx, r.out.proposals[round][0]))
	r.derived(nil)
	x.onLocalTimeout(r.ctx) // the loop takes the timer before the report
	r.loopTurn()
	require.Equal(t, [3]int{1, 0, 1}, r.out.counts(round))

	// a replaced store owes nothing: the held vote is of a block the new store may not hold
	round = r.enterRound()
	x.processNewRoundEvent(r.ctx)
	r.withhold()
	require.NoError(t, x.onProposalMsg(r.ctx, r.out.proposals[round][0]))
	x.heldBack.store = &storage.BlockStore{}
	r.derived(nil)
	r.loopTurn()
	require.Equal(t, [3]int{1, 0, 0}, r.out.counts(round))
	require.Nil(t, x.heldBack)
}

// The chain needs the checkpoint-started root's vote in every round, and the duties of every committed head arrive later than the gate waits.
// It goes on at that pace with no timeout, and signals from many sides at once release at most one proposal and one vote per round.
func TestCheckpointRootKeepsPaceWhenDutiesArriveAfterTheWait(t *testing.T) {
	const late = dutyWait + 150*time.Millisecond
	var slow atomic.Bool
	rc := startReturningCustody(t, new(votingFollower).replaysJumps(t), custodyHooks{fresh: func(_ *rulesCluster, fresh *rulesRoot) {
		derive := fresh.cm.duties.derive
		fresh.cm.duties.derive = func() (dutyResult, bool) {
			if slow.Load() {
				time.Sleep(late)
			}
			return derive()
		}
	}})
	c, cm := rc.c, rc.fresh.cm
	t.Cleanup(func() { // before the stores close
		slow.Store(false)
		c.stop()
		awaitIdle(t, cm.duties)
	})
	require.NoError(t, rc.journal.SetGate(true, rc.generation))
	out := c.record(rc.id) // of the returning root only: the host it replaced is stopped
	require.Eventually(t, func() bool { return out.voted() > 3 }, replayWait, 20*time.Millisecond)

	// Withhold exactly one incumbent's vote per round. Every QC still needs
	// the returning root, but no incumbent looks absent for a whole silence
	// window (which would correctly trigger early timeouts).
	base := c.net.getFilter()
	incumbents := c.roots[:3]
	c.net.setFilter(func(from, to peer.ID, msg any) bool {
		vote, ok := msg.(*abdrc.VoteMsg)
		return base(from, to, msg) || ok && from == incumbents[vote.VoteInfo.RoundNumber%uint64(len(incumbents))].node.PeerConf.ID
	})
	slow.Store(true)
	// the incumbents can be ahead of the root, in rounds certified before its vote was needed
	start := cm.CurrentRound()
	for _, r := range c.roots[:3] {
		start = max(start, r.cm.CurrentRound())
	}
	start += 2
	time.Sleep(2 * late) // derivations begun before

	ctx, cancel := context.WithCancel(t.Context())
	var wg sync.WaitGroup
	t.Cleanup(func() { cancel(); wg.Wait() })
	for i := range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ctx.Err() == nil {
				if i%2 == 0 {
					select {
					case cm.duties.ready <- struct{}{}:
					default:
					}
				} else {
					cm.RefreshVRDuties(cm.blockStore())
				}
				time.Sleep(time.Millisecond)
			}
		}()
	}
	// Observe a real proposal as well as at least 16 full rounds, regardless of leader order.
	const least = 16
	require.Eventually(t, func() bool {
		round := cm.CurrentRound()
		return round > start+least && out.ledIn(start, round-1)
	}, replayWait, 20*time.Millisecond)
	rounds := cm.CurrentRound() - 1 - start
	cancel()
	wg.Wait()

	proposed, voted := 0, 0
	for round := start; round < start+rounds; round++ {
		n := out.counts(round)
		require.LessOrEqual(t, n[0], 1, "round %d", round)
		require.LessOrEqual(t, n[1], 1, "round %d", round)
		require.Zero(t, n[2], "round %d timed out", round)
		if n[1] == 0 {
			t.Logf("no vote in round %d", round)
		}
		proposed, voted = proposed+n[0], voted+n[1]
	}
	require.NotZero(t, proposed, "the root led some of the rounds")
	require.EqualValues(t, rounds, voted, "a certificate of every round needs the root's vote")
	_, conflicts := rc.log.snapshot()
	require.Empty(t, conflicts)
}
