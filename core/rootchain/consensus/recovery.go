package consensus

import (
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"

	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
)

const recoveryRequestInterval = 800 * time.Millisecond
const recoveryBatchSize = 2

type recoveryTarget struct {
	qc      *drctypes.QuorumCert
	trigger any
	// lock marks a recovery this root starts by itself, towards the certificate of its own lock (lock_recovery.go). Perhaps no other root
	// can answer it, so it ends once all are asked, and yields to any recovery the network's messages ask for.
	lock bool
}

type recoveryState struct {
	m      sync.Mutex
	target recoveryTarget
	timer  *time.Timer
	peers  []peer.ID
	next   int
	asked  int // requests sent
}

func (rs *recoveryState) InRecovery() bool {
	return rs.currentTarget().qc != nil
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
	if rs.timer != nil {
		rs.timer.Stop()
	}
	rs.target, rs.timer, rs.peers, rs.next, rs.asked = recoveryTarget{}, nil, nil, 0, 0
}

// setTarget takes a QC already authenticated by the consensus worker. It reports entry into recovery.
func (rs *recoveryState) setTarget(target recoveryTarget) bool {
	rs.m.Lock()
	defer rs.m.Unlock()

	entering := rs.target.qc == nil
	if entering || rs.target.lock || target.qc.GetRound() > rs.target.qc.GetRound() {
		rs.target = target
	}
	return entering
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
	first := make([]peer.ID, 0, recoveryBatchSize)
	for _, id := range eligible {
		if _, ok := rs.target.qc.Signatures[id.String()]; ok {
			first = append(first, id)
			if len(first) == recoveryBatchSize {
				break
			}
		}
	}
	rs.peers = eligible
	rs.peers = slices.DeleteFunc(rs.peers, func(id peer.ID) bool { return slices.Contains(first, id) })
	rs.peers = append(rs.peers, first...)
	rs.asked = len(first)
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

func (rs *recoveryState) retry(tick <-chan time.Time) []peer.ID {
	rs.m.Lock()
	defer rs.m.Unlock()

	// Each recovery owns a distinct timer. A tick selected for a cleared recovery
	// cannot send a request or change the deadline of its replacement.
	if rs.timer == nil || rs.timer.C != tick {
		return nil
	}
	if rs.target.lock && rs.asked >= len(rs.peers) {
		rs.clear() // the next refused timeout starts it again
		return nil
	}
	rs.timer.Reset(recoveryRequestInterval)
	size := min(recoveryBatchSize, len(rs.peers))
	batch := make([]peer.ID, 0, size)
	for range size {
		batch = append(batch, rs.peers[rs.next])
		rs.next = (rs.next + 1) % len(rs.peers)
	}
	rs.asked += size
	return batch
}

func (rs *recoveryState) String() string {
	target := rs.currentTarget()
	if target.qc == nil {
		return "<nil>"
	}
	return fmt.Sprintf("toRound: %d trigger %T", target.qc.GetRound(), target.trigger)
}
