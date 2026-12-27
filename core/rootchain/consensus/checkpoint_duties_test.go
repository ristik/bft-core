package consensus

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
)

// scriptedHead is a committed head the test moves, and a derivation the test can hold and script.
type scriptedHead struct {
	mu      sync.Mutex
	pos     dutyPos
	result  error
	hold    chan struct{} // non-nil: every derivation waits for it to be closed
	derived atomic.Int32
	moveTo  *dutyPos // non-nil: the head moves here while the next derivation runs
}

func (h *scriptedHead) head() (dutyPos, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.pos, nil
}

func (h *scriptedHead) set(f func(h *scriptedHead)) {
	h.mu.Lock()
	defer h.mu.Unlock()
	f(h)
}

func (h *scriptedHead) derive() (dutyResult, bool) {
	h.mu.Lock()
	at, hold, result := h.pos, h.hold, h.result
	h.mu.Unlock()
	h.derived.Add(1)
	if hold != nil {
		<-hold
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.moveTo != nil {
		h.pos, h.moveTo = *h.moveTo, nil
	}
	if h.pos != at {
		return dutyResult{}, false
	}
	return dutyResult{at: at, err: result, t: time.Now()}, true
}

func newScriptedDeriver(h *scriptedHead) *dutyDeriver {
	d := newDutyDeriver(h.head, h.derive)
	d.wait, d.recheck = 100*time.Millisecond, 300*time.Millisecond
	return d
}

func TestDutyDeriverAnswersOnlyForTheExactPosition(t *testing.T) {
	store := &storage.BlockStore{}
	h := &scriptedHead{pos: dutyPos{store: store, epoch: 2, round: 10}}
	d := newScriptedDeriver(h)

	require.NoError(t, d.DutiesComplete(2, 10), "a fast derivation answers within the wait")
	require.NoError(t, d.DutiesComplete(2, 10))
	require.EqualValues(t, 1, h.derived.Load(), "a complete result holds for its position")

	require.ErrorContains(t, d.DutiesComplete(2, 11), "moved", "an ask about another position than the head is no answer")
	require.ErrorContains(t, d.DutiesComplete(3, 10), "moved")

	h.set(func(h *scriptedHead) { h.pos.round = 11 })
	require.NoError(t, d.DutiesComplete(2, 11))
	require.EqualValues(t, 2, h.derived.Load(), "a new committed position is derived again")

	// a recovery that swaps the store is another position at the same round
	h.set(func(h *scriptedHead) { h.pos.store = &storage.BlockStore{} })
	require.NoError(t, d.DutiesComplete(2, 11))
	require.EqualValues(t, 3, h.derived.Load(), "a result of the previous store is no answer for the new one")
}

func TestDutyDeriverNeverBlocksTheGateOnASlowDerivation(t *testing.T) {
	h := &scriptedHead{pos: dutyPos{epoch: 2, round: 10}, hold: make(chan struct{})}
	d := newScriptedDeriver(h)

	start := time.Now()
	err := d.DutiesComplete(2, 10)
	require.ErrorContains(t, err, "still being derived", "a derivation that does not finish in the wait closes the gate")
	require.Less(t, time.Since(start), time.Second, "the ask waits at most the bound")
	start = time.Now()
	require.ErrorContains(t, d.DutiesComplete(2, 10), "still being derived")
	require.Less(t, time.Since(start), d.wait/2, "a head already waited for is not waited for again")
	require.EqualValues(t, 1, h.derived.Load(), "asks while a derivation runs start no second one")

	h.set(func(h *scriptedHead) { close(h.hold); h.hold = nil })
	require.Eventually(t, func() bool { return d.DutiesComplete(2, 10) == nil }, 2*time.Second, 10*time.Millisecond,
		"the finished derivation is cached for the next ask at the same head")
	require.EqualValues(t, 1, h.derived.Load())
}

func TestDutyDeriverRederivesAnIncompleteReport(t *testing.T) {
	h := &scriptedHead{pos: dutyPos{epoch: 2, round: 10}, result: errors.New("vr: backfilling")}
	d := newScriptedDeriver(h)

	require.ErrorContains(t, d.DutiesComplete(2, 10), "backfilling")
	require.ErrorContains(t, d.DutiesComplete(2, 10), "backfilling")
	require.EqualValues(t, 1, h.derived.Load(), "an incomplete result is reused within the recheck interval")

	h.set(func(h *scriptedHead) { h.result = nil })
	require.Eventually(t, func() bool { return d.DutiesComplete(2, 10) == nil }, 3*time.Second, 20*time.Millisecond,
		"after the recheck interval the report is derived again at the same head (a backfill completes without a commit)")
	require.EqualValues(t, 2, h.derived.Load())
}

func TestDutyDeriverPublishesNothingForAHeadThatMoved(t *testing.T) {
	h := &scriptedHead{pos: dutyPos{epoch: 2, round: 10}, moveTo: &dutyPos{epoch: 2, round: 11}}
	d := newScriptedDeriver(h)

	require.Error(t, d.DutiesComplete(2, 10), "the head moved while its duties were derived: no answer for it")
	d.mu.Lock()
	require.Nil(t, d.last.Load(), "a derivation whose head moved publishes no result")
	d.mu.Unlock()
	require.NoError(t, d.DutiesComplete(2, 11), "the ask about the new head derives it")
}

func TestDutyDeriverKickDerivesAheadOfTheAsk(t *testing.T) {
	h := &scriptedHead{pos: dutyPos{epoch: 2, round: 10}}
	d := newScriptedDeriver(h)
	d.wait = 0 // the ask itself does not wait: only a derivation started by the commit can answer it

	d.kick()
	require.Eventually(t, func() bool { return h.derived.Load() == 1 }, time.Second, 5*time.Millisecond)
	require.Eventually(t, func() bool { return d.DutiesComplete(2, 10) == nil }, time.Second, 5*time.Millisecond)
	d.kick()
	time.Sleep(50 * time.Millisecond)
	require.EqualValues(t, 1, h.derived.Load(), "a kick at a head whose complete result is cached derives nothing")
}

// Review r4 P3: a construction does not change the caller's custody option, so a second construction from it gets its own deriver.
func TestCustodyOptionIsNotChangedByAConstruction(t *testing.T) {
	opts := []Option{WithCheckpointCustody(CheckpointCustody{})}
	first, err := LoadConf(opts)
	require.NoError(t, err)
	custody, duties := custodyOf(first.Custody, func() *ConsensusManager { return nil })
	require.NotNil(t, duties)
	require.Same(t, duties, custody.Duties)
	again, err := LoadConf(opts)
	require.NoError(t, err)
	require.Nil(t, again.Custody.Duties, "the option still names no duties")
	_, other := custodyOf(again.Custody, func() *ConsensusManager { return nil })
	require.NotSame(t, duties, other, "a second construction gets its own deriver")

	own := dutiesFunc(func(uint64, uint64) error { return nil })
	withOwn, err := LoadConf([]Option{WithCheckpointCustody(CheckpointCustody{Duties: own})})
	require.NoError(t, err)
	custody, duties = custodyOf(withOwn.Custody, func() *ConsensusManager { return nil })
	require.Nil(t, duties, "a test's own duties are kept")
	require.NotNil(t, custody.Duties)
}

func TestDutyDeriverRefreshesIncompleteResultAfterObserverUpdate(t *testing.T) {
	hold := make(chan struct{})
	h := &scriptedHead{pos: dutyPos{epoch: 2, round: 10}, hold: hold, result: errors.New("vr: publication missing")}
	d := newScriptedDeriver(h)
	d.recheck = time.Hour
	t.Cleanup(func() {
		select {
		case <-hold:
		default:
			close(hold)
		}
	})

	d.kick()
	require.Eventually(t, func() bool { return h.derived.Load() == 1 }, time.Second, 5*time.Millisecond)
	h.set(func(h *scriptedHead) { h.hold, h.result = nil, nil })
	d.request(true) // durable acknowledgement arrives during an in-flight incomplete derivation
	close(hold)
	require.Eventually(t, func() bool { return d.DutiesComplete(2, 10) == nil }, time.Second, 5*time.Millisecond)
	require.EqualValues(t, 2, h.derived.Load())
}

func TestPendingApplicationExpiresOnRecoveryOrEpochChange(t *testing.T) {
	pos := dutyPos{store: &storage.BlockStore{}, epoch: 2, round: 10}
	pending := pendingApplication{storage.DutyRange{From: 1, To: 2}}
	h := &scriptedHead{pos: pos, result: pending}
	g := &votingGate{duties: newScriptedDeriver(h), installed: func() uint64 { return pos.epoch }, committed: func() (uint64, uint64) { return pos.epoch, pos.round }}
	require.NoError(t, g.suffixAndDuties(2, ordinaryConsensus))
	pos.store = &storage.BlockStore{}
	h.set(func(h *scriptedHead) { h.pos, h.result = pos, errors.New("restored prefix unavailable") })
	require.ErrorContains(t, g.suffixAndDuties(2, ordinaryConsensus), "restored prefix")
	pos.round++
	h.set(func(h *scriptedHead) { h.pos, h.result = pos, pending })
	require.NoError(t, g.suffixAndDuties(2, ordinaryConsensus))
	pos.epoch++
	h.set(func(h *scriptedHead) { h.pos, h.result = pos, errors.New("new proof required") })
	require.ErrorContains(t, g.suffixAndDuties(3, ordinaryConsensus), "new proof required")
}
