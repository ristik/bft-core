package consensus

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
)

// dutyWait bounds how long the voting gate waits for the duty report of the exact committed head when its derivation is still running. The
// report is derived off the signing path (a commit starts it), so the wait normally ends at once; a slow custody proof (eth_getProof, up to
// custodyProveTimeout) closes the gate for this ask instead of stalling the consensus loop, and the result is cached for the next ask at the
// same head.
const dutyWait = 250 * time.Millisecond

// dutyRecheck is how long an incomplete duty report at one committed position is reused before it is derived again (a backfill or a custody
// proof can complete without a commit). A complete report holds only for the exact committed position it was derived at.
const dutyRecheck = 2 * time.Second

// dutyPos is a committed position of one block store: a recovery that swaps the store is another position even at the same round.
type dutyPos struct {
	store        *storage.BlockStore
	epoch, round uint64
}

// dutyResult is the duty completeness derived at one committed position: nil err is complete.
type dutyResult struct {
	at  dutyPos
	err error
	t   time.Time
}

// dutyDeriver derives a checkpoint-started root's duty report in the background, one derivation at a time, and keeps the newest result bound
// to the exact position it was derived at. The voting gate reads it through DutiesComplete: a result of another position, or none, is no
// answer, and after at most dutyWait it is a closed gate, never a blocked consensus loop.
type dutyDeriver struct {
	// head is the current committed position; derive derives the report at the current head and returns the position it is of, or false
	// when the head moved while it was derived.
	head    func() (dutyPos, error)
	derive  func() (dutyResult, bool)
	wait    time.Duration
	recheck time.Duration

	mu      sync.Mutex
	last    atomic.Pointer[dutyResult]
	changed chan struct{} // closed and replaced whenever last changes
	ready   chan struct{} // signals the consensus loop that last changed, so it can take up what the round is still owed (resumeSilenced)
	running bool
	again   bool // a kick arrived while a derivation was running: derive once more when it ends
	refresh bool // an observer update arrived while a derivation was running: retry even a recent incomplete result
	// waited is the position an ask already waited for without an answer: later asks about it do not wait again, so the consensus loop
	// spends at most one wait per committed head however often it asks
	waited dutyPos
}

func newDutyDeriver(head func() (dutyPos, error), derive func() (dutyResult, bool)) *dutyDeriver {
	return &dutyDeriver{head: head, derive: derive, wait: dutyWait, recheck: dutyRecheck,
		changed: make(chan struct{}), ready: make(chan struct{}, 1)}
}

// kick starts a derivation at the current head unless the newest result is already of it (and complete, or recent). It never blocks.
func (d *dutyDeriver) kick() {
	d.request(false)
}

func (d *dutyDeriver) request(refresh bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.kickLocked(refresh)
}

func (d *dutyDeriver) kickLocked(refresh bool) {
	if d.running {
		d.again = true
		d.refresh = d.refresh || refresh
		return
	}
	last := d.last.Load()
	if pos, err := d.head(); err == nil && last != nil && last.at == pos && (last.err == nil || !refresh && time.Since(last.t) < d.recheck) {
		return
	}
	d.running = true
	go d.run()
}

func (d *dutyDeriver) run() {
	res, ok := d.derive()
	d.mu.Lock()
	defer d.mu.Unlock()
	if ok {
		d.last.Store(&res)
		close(d.changed)
		d.changed = make(chan struct{})
		select {
		case d.ready <- struct{}{}:
		default: // the loop has not taken the previous signal yet: one is enough, it reads the newest result
		}
	}
	d.running = false
	if d.again {
		// A commit can move the head and a durable observer update can complete duties at the same head.
		refresh := d.refresh
		d.again, d.refresh = false, false
		d.kickLocked(refresh)
	}
}

// DutiesComplete is the gate's DutyCompleteness: the cached result of exactly (epoch, round) at the current store, waiting at most d.wait for
// a derivation of it to finish. A missing or stale result is an error, so the gate stays closed.
func (d *dutyDeriver) DutiesComplete(epoch, round uint64) error {
	pos, err := d.head()
	if err != nil {
		return err
	}
	if pos.epoch != epoch || pos.round != round {
		return fmt.Errorf("the committed head moved to epoch %d round %d", pos.epoch, pos.round)
	}
	pending := fmt.Errorf("the duties at epoch %d round %d are still being derived", epoch, round)
	timer := time.NewTimer(d.wait)
	defer timer.Stop()
	for {
		d.mu.Lock()
		last, changed := d.last.Load(), d.changed
		if last != nil && last.at == pos {
			if last.err != nil && time.Since(last.t) >= d.recheck {
				d.kickLocked(false) // derive the incomplete report again; this ask answers with the one it has
			}
			d.mu.Unlock()
			return last.err
		}
		d.kickLocked(false)
		if d.waited == pos {
			d.mu.Unlock()
			return pending
		}
		d.mu.Unlock()
		select {
		case <-changed:
		case <-timer.C:
			d.mu.Lock()
			d.waited = pos
			d.mu.Unlock()
			return pending
		}
	}
}

// managerDuties is the manager's own duty deriver: PR 2's reconstruction (CheckpointDuties) at the committed head, accepted as a result of
// that head only when the head did not move and the store was not swapped while it was derived. The manager is read through a function: the
// gate is built before the manager is assigned.
func managerDuties(manager func() *ConsensusManager) *dutyDeriver {
	head := func() (dutyPos, error) {
		x := manager()
		if x == nil {
			return dutyPos{}, fmt.Errorf("the consensus manager is not constructed yet")
		}
		store := x.blockStore()
		if store == nil {
			return dutyPos{}, fmt.Errorf("no block store")
		}
		e, r := store.CommittedPosition()
		return dutyPos{store: store, epoch: e, round: r}, nil
	}
	derive := func() (dutyResult, bool) {
		before, err := head()
		if err != nil {
			return dutyResult{}, false
		}
		report := manager().checkpointDutiesOf(before.store)
		after, err := head()
		if err != nil || after != before {
			return dutyResult{}, false
		}
		res := dutyResult{at: before, t: time.Now()}
		if report.Epoch != before.epoch || report.Round != before.round {
			res.err = fmt.Errorf("the duty report is of (%d,%d), expected the committed position (%d,%d)", report.Epoch, report.Round, before.epoch, before.round)
		} else {
			res.err = dutiesComplete(report)
		}
		return res, true
	}
	return newDutyDeriver(head, derive)
}

// custodyOf is the custody a manager signs with: a copy of the caller's option (which is not this manager's to change, so a second
// construction from it gets its own deriver), with the manager's own duty deriver when the option names none.
func custodyOf(option *CheckpointCustody, manager func() *ConsensusManager) (CheckpointCustody, *dutyDeriver) {
	custody := *option
	if custody.Duties != nil {
		return custody, nil
	}
	// the duties are this root's own reconstruction (PR 2), derived in the background per committed head
	duties := managerDuties(manager)
	custody.Duties = duties
	return custody, duties
}

// silencedRound is what this root held back in one round because its voting gate was closed: the round's proposal, its vote for the executed
// proposal, or its timeout vote. The duties of a new committed head are derived off the consensus loop and can complete just after the only
// event that asks for the proposal or the vote, and no other event of the round asks again.
type silencedRound struct {
	store   *storage.BlockStore
	round   uint64
	propose bool
	vote    *deferredVote
	timeout bool
}

// holdBack notes what this root did not send in the current round because it found the gate closed. A root without a duty deriver has nothing
// that would take it up again.
func (x *ConsensusManager) holdBack(note func(*silencedRound)) {
	if x.duties == nil {
		return
	}
	store, round := x.blockStore(), x.pacemaker.GetCurrentRound()
	if x.heldBack == nil || x.heldBack.store != store || x.heldBack.round != round {
		x.heldBack = &silencedRound{store: store, round: round}
	}
	note(x.heldBack)
}

// dutiesReady signals a newly derived duty report; nil (never ready) for a root without its own deriver.
func (x *ConsensusManager) dutiesReady() <-chan struct{} {
	if x.duties == nil {
		return nil
	}
	return x.duties.ready
}

// resumeSilenced takes up, once, what this root held back in the current round, after a new duty report opened the gate. It only repeats the
// ordinary attempt: the gate, the leader, the proposal reservation and the vote's safety rules are asked again, and a round that has ended
// or a store that was replaced owes nothing. A report that leaves the gate closed keeps the record for the next one.
func (x *ConsensusManager) resumeSilenced(ctx context.Context) {
	s := x.heldBack
	if s == nil {
		return
	}
	if s.round != x.pacemaker.GetCurrentRound() || s.store != x.blockStore() {
		x.heldBack = nil
		return
	}
	if x.checkpointSilent() {
		return
	}
	x.heldBack = nil
	switch {
	case x.pacemaker.GetTimeoutVote() != nil: // this root already gave the round up
	case s.timeout:
		// A silent recovery owner can trigger a timeout before the timer expires.
		// We already chose to leave this round. Send only the timeout and
		// discard any held vote or proposal rather than reopen the round.
		x.sendTimeoutVote(ctx, "duties_ready")
	case s.vote != nil:
		// before the proposal: the first round of an epoch asks every root to propose, its leader or not, and a root that holds a vote has
		// executed that leader's proposal
		x.deferred = s.vote
		x.voteDeferred(ctx)
	case s.propose:
		x.log.InfoContext(ctx, "duties complete, proposing in the round", "round", s.round)
		x.processNewRoundEvent(ctx)
	}
}
