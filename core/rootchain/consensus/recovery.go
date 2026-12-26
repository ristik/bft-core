package consensus

import (
	"context"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"

	"github.com/unicitynetwork/bft-core/core/network"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
)

const recoveryRequestInterval = 800 * time.Millisecond
const recoveryBatchSize = 2
const lockRecoveryPause = 5 * time.Second

type recoveryTarget struct {
	qc      *drctypes.QuorumCert
	trigger any
	poll    bool // a one-shot checkpoint answer, until a live message raises the target
	// lock marks a recovery this root starts by itself, towards the certificate of its own lock (lock_recovery.go). Perhaps no other root
	// can answer it, so it ends once all are asked, and yields to any recovery the network's messages ask for.
	lock bool
}

type recoveryState struct {
	m               sync.Mutex
	target          recoveryTarget
	active, waiting *recoveryAnswer
	cached          witnessBatch
	timer           *time.Timer
	peers           []peer.ID
	next            int
	tried           int    // positions visited, including failed sends
	requested       uint64 // last target successfully requested
	proposals       []*queuedProposal

	// A recovery towards this root's own lock that asked everybody in vain is tried again after a pause that doubles up to 16 times the first.
	exhausted  bool // the last batch was sent, but an answer is still in flight
	lockPasses int
	lockAgain  time.Time
}

// stateAnswerWait is how long an answer to a state request is taken: the time a root needs to begin it, and the time the largest one takes.
const stateAnswerWait = 30*time.Second + abdrc.MaxStateFrame/network.RootStateMinRate*time.Second

// stateRequests holds which roots were asked for their state and have not answered. The network reads no other state, and one for each
// request: a request is used up when its answer begins to arrive. A root can be asked again while its answer is on the way.
type stateRequests struct {
	m       sync.Mutex
	roots   map[peer.ID]stateRequest
	arrival time.Time // when the answer now arriving was first seen
}

type stateRequest struct {
	open     bool // no answer yet
	arriving bool // the network reads an answer
	until    time.Time
}

// A recovery asks again every recoveryRequestInterval. While an answer arrives it pauses for up to arrivalPause: with a large state more
// answers would only share the same path and slow each other down. After the pause it asks for at least arrivalPause/4 before the next one,
// so that a root that sends slowly on purpose cannot hold it up.
const arrivalPause = 8 * time.Second

func (r *stateRequests) ask(peers []peer.ID, now time.Time) {
	r.m.Lock()
	defer r.m.Unlock()
	if r.roots == nil {
		r.roots = make(map[peer.ID]stateRequest)
	}
	for _, p := range peers {
		r.roots[p] = stateRequest{open: true, arriving: r.roots[p].arriving, until: now.Add(stateAnswerWait)}
	}
}

// arrives reports whether p, which begins to send a state, was asked for one, and uses the request up.
func (r *stateRequests) arrives(p peer.ID, now time.Time) bool {
	r.m.Lock()
	defer r.m.Unlock()
	req := r.roots[p]
	if !req.open || !now.Before(req.until) {
		return false
	}
	req.open, req.arriving = false, true
	r.roots[p] = req
	if now.Sub(r.arrival) >= arrivalPause*5/4 {
		r.arrival = now
	}
	return true
}

func (r *stateRequests) arriving(now time.Time) bool {
	r.m.Lock()
	defer r.m.Unlock()
	return now.Sub(r.arrival) < arrivalPause
}

// answered takes note of a state of p and reports whether p was asked for it.
func (r *stateRequests) answered(p peer.ID, now time.Time) bool {
	r.m.Lock()
	defer r.m.Unlock()
	req := r.roots[p]
	asked := (req.arriving || req.open) && now.Before(req.until)
	if !req.arriving { // a network that does not ask whether it may read
		req.open = false
	}
	req.arriving = false
	if asked {
		r.roots[p], r.arrival = req, time.Time{}
	}
	return asked
}

func (x *ConsensusManager) askForState(ctx context.Context, peers []peer.ID) error {
	req := &abdrc.StateRequestMsg{NodeId: x.id.String(), Round: x.recovery.ToRound()}
	if err := x.net.Send(ctx, req, peers...); err != nil {
		return err
	}
	x.states.ask(peers, time.Now())
	x.recovery.requested = req.Round
	return nil
}

// AwaitsState reports whether this root has asked id for a state that has not begun to arrive, and uses the request up. The network asks when
// id begins to send one (network.RootConsensusGate).
func (x *ConsensusManager) AwaitsState(id peer.ID) bool { return x.states.arrives(id, time.Now()) }

func (rs *recoveryState) InRecovery() bool {
	return rs.currentTarget().qc != nil
}

// Proposals join a recovery, except one towards this root's own lock.
func (rs *recoveryState) joins() bool {
	target := rs.currentTarget()
	return target.qc != nil && !target.lock
}

// startTimer arms the retry timer again after a join stopped it.
func (rs *recoveryState) startTimer() {
	rs.m.Lock()
	defer rs.m.Unlock()
	rs.timer = time.NewTimer(recoveryRequestInterval)
}

func (rs *recoveryState) ToRound() uint64 {
	return rs.currentTarget().qc.GetRound()
}

func (rs *recoveryState) currentTarget() recoveryTarget {
	rs.m.Lock()
	defer rs.m.Unlock()
	return rs.target
}

func (rs *recoveryState) Clear() any {
	rs.m.Lock()
	defer rs.m.Unlock()

	trigger := rs.target.trigger
	rs.clear()
	return trigger
}

func (rs *recoveryState) clear() {
	if rs.active != nil && rs.active.cancel != nil {
		rs.active.cancel()
	}
	rs.active, rs.waiting, rs.cached = nil, nil, witnessBatch{}
	if rs.timer != nil {
		rs.timer.Stop()
	}
	rs.proposals, rs.requested, rs.exhausted = nil, 0, false
	rs.target, rs.timer, rs.peers, rs.next, rs.tried = recoveryTarget{}, nil, nil, 0, 0
}

// lockPass is the number of complete vain passes towards the root's own lock, and whether the next one may start.
func (rs *recoveryState) lockPass() (passes int, due bool) {
	rs.m.Lock()
	defer rs.m.Unlock()
	return rs.lockPasses, rs.target.qc == nil && !time.Now().Before(rs.lockAgain)
}

// setTarget takes an authenticated QC. A live target starts requests on
// entry or when it supersedes a one-shot poll, keeping any existing timer.
func (rs *recoveryState) setTarget(target recoveryTarget) bool {
	rs.m.Lock()
	defer rs.m.Unlock()

	if rs.target.qc != nil && !rs.target.lock && target.qc.GetRound() <= rs.target.qc.GetRound() {
		return false
	}
	start := rs.target.qc == nil || rs.target.poll || rs.exhausted
	rs.exhausted = false
	rs.target = target
	return start
}

func recoveryQC(msg any) (*drctypes.QuorumCert, error) {
	var qc *drctypes.QuorumCert
	switch mt := msg.(type) {
	case *abdrc.ProposalMsg:
		if mt != nil && mt.Block != nil {
			qc = mt.Block.Qc
		}
	case *abdrc.VoteMsg:
		if mt != nil {
			qc = mt.HighQc
		}
	case *abdrc.TimeoutMsg:
		if mt != nil && mt.Timeout != nil {
			qc = mt.Timeout.HighQc
		}
	case *drctypes.QuorumCert:
		qc = mt
	default:
		return nil, fmt.Errorf("unknown message type, cannot be used for recovery: %T", msg)
	}
	if qc == nil || qc.VoteInfo == nil {
		return nil, fmt.Errorf("recovery trigger %T has no QC", msg)
	}
	return qc, nil
}

// startRequests runs once per recovery. The rotation starts with the peers
// skipped by the first batch and eventually tries every eligible peer again.
func (rs *recoveryState) startRequests(committee []peer.ID, self peer.ID) []peer.ID {
	rs.m.Lock()
	defer rs.m.Unlock()

	eligible := make([]peer.ID, 0, len(committee))
	for _, id := range committee {
		if id != "" && id != self {
			eligible = append(eligible, id)
		}
	}
	slices.Sort(eligible)
	eligible = slices.Compact(eligible)
	if n := len(eligible); rs.target.lock && n > 0 { // another pass starts with other roots
		k := rs.lockPasses * recoveryBatchSize % n
		eligible = slices.Concat(eligible[k:], eligible[:k])
	}
	first := make([]peer.ID, 0, recoveryBatchSize)
	for _, id := range eligible {
		if _, ok := rs.target.qc.Signatures[id.String()]; ok {
			first = append(first, id)
			if len(first) == recoveryBatchSize {
				break
			}
		}
	}
	rs.peers = slices.DeleteFunc(eligible, func(id peer.ID) bool { return slices.Contains(first, id) })
	rs.peers = append(rs.peers, first...)
	rs.tried = len(first)
	rs.timer = time.NewTimer(recoveryRequestInterval)
	return first
}

func (rs *recoveryState) tick() <-chan time.Time {
	rs.m.Lock()
	defer rs.m.Unlock()
	if rs.timer == nil {
		return nil
	}
	return rs.timer.C
}

// postpone starts the wait for the next retry again.
func (rs *recoveryState) postpone(tick <-chan time.Time) {
	rs.m.Lock()
	defer rs.m.Unlock()
	if rs.timer != nil && rs.timer.C == tick {
		rs.timer.Reset(recoveryRequestInterval)
	}
}

func (rs *recoveryState) retry(tick <-chan time.Time) []peer.ID {
	rs.m.Lock()
	defer rs.m.Unlock()

	// Each recovery owns a distinct timer. A tick selected for a cleared recovery
	// cannot send a request or change the deadline of its replacement.
	if rs.timer == nil || rs.timer.C != tick {
		return nil
	}
	if rs.target.lock && rs.tried >= len(rs.peers) {
		rs.timer.Stop()
		rs.timer = nil
		rs.exhausted = true
		rs.finishRequestsLocked()
		return nil
	}
	rs.timer.Reset(recoveryRequestInterval)
	size := min(recoveryBatchSize, len(rs.peers))
	if rs.target.lock {
		size = min(size, len(rs.peers)-rs.tried)
	}
	batch := make([]peer.ID, 0, size)
	for range size {
		batch = append(batch, rs.peers[rs.next])
		rs.next = (rs.next + 1) % len(rs.peers)
	}
	rs.tried += size
	return batch
}

// A poll and an exhausted lock pass both finish after the last answer.
// A live retarget takes over the exchange and starts its own timer.
func (rs *recoveryState) finishRequests() {
	rs.m.Lock()
	defer rs.m.Unlock()
	rs.finishRequestsLocked()
}

func (rs *recoveryState) finishRequestsLocked() {
	if rs.active != nil || rs.waiting != nil {
		return
	}
	if rs.exhausted {
		rs.lockAgain = time.Now().Add(lockRecoveryPause << min(rs.lockPasses, 4))
		rs.lockPasses++
	}
	if rs.exhausted || rs.target.poll {
		rs.clear()
	}
}

func (rs *recoveryState) String() string {
	target := rs.currentTarget()
	if target.qc == nil {
		return "<nil>"
	}
	return fmt.Sprintf("toRound: %d trigger %T", target.qc.GetRound(), target.trigger)
}
