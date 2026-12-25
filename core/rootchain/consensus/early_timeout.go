package consensus

import (
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/leader"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
)

// Owned by the manager loop. A restart or recovered state starts a full
// observation window even when the parent already shows omissions. Only an
// epoch change in the running process keeps what this root heard before.
type leaderActivity struct {
	since    uint64
	signed   map[string]uint64
	previous *leader.Previous // nil in a context without knowledge of the epoch before
}

func (x *ConsensusManager) resetLeaderActivity() {
	if _, ok := x.leaderSelector.(*leader.EpochReputation); ok {
		x.activity = &leaderActivity{since: x.pacemaker.GetCurrentRound(), signed: make(map[string]uint64)}
	}
}

// closedActivity is what a root knows of silent members at the end of an epoch.
type closedActivity struct {
	leaderActivity
	selector *leader.EpochReputation
	last     uint64 // the last round completed
}

// closeLeaderActivity reads it before the switch resets the old context.
func (x *ConsensusManager) closeLeaderActivity() *closedActivity {
	e, ok := x.leaderSelector.(*leader.EpochReputation)
	round := x.pacemaker.GetCurrentRound()
	if !ok || x.activity == nil || round == 0 {
		return nil
	}
	return &closedActivity{leaderActivity: *x.activity, selector: e, last: round - 1}
}

// carryLeaderActivity gives the started successor what this root heard, or
// didn't hear, from the members who stay with their key. It changes nothing
// but this root's early timeout. The certificates come from the installed
// anchor and reach back one epoch only.
func (x *ConsensusManager) carryLeaderActivity(old *closedActivity) {
	e, ok := x.leaderSelector.(*leader.EpochReputation)
	if !ok || old == nil || x.activity == nil || x.epochAnchor == nil {
		return
	}
	b, err := x.blockStore().Block(x.epochAnchor.Slot)
	if err != nil {
		return
	}
	previous := e.Previous(old.selector, b.ShardState.Leader, old.last, x.id)
	if previous == nil {
		return
	}
	x.activity = &leaderActivity{since: previous.Round(old.since), signed: e.Signed(previous, old.signed, x.activity.since), previous: previous}
}

// Fresh messages already passed verification. A late one still has to
// authenticate its author before it can veto an early timeout. Record the
// signed round, never the arrival round.
func (x *ConsensusManager) observeSignature(author string, epoch, round uint64, verifyLate func() error) {
	a := x.activity
	if a == nil || round <= max(a.since, a.signed[author]) || x.checkWeightEpoch(epoch) != nil {
		return
	}
	current := x.pacemaker.GetCurrentRound()
	if round > current && round-current > 1 {
		return
	}
	if verifyLate == nil || verifyLate() == nil {
		a.signed[author] = round
	}
}

func (x *ConsensusManager) silentLeader(round uint64) bool {
	e, ok := x.leaderSelector.(*leader.EpochReputation)
	if !ok || x.activity == nil || x.recovery.InRecovery() || x.checkpointSilent() {
		return false
	}
	a := x.activity
	qc := x.blockStore().GetHighQc()
	if qc == nil { // no certificate of the epoch yet
		return a.previous != nil && e.ShouldTimeout(nil, round, x.id, a.since, a.signed, a.previous)
	}
	b, err := x.blockStore().Block(qc.GetRound())
	if err != nil || storage.CheckQcOfBlock(qc, b) != nil || b.ShardState.Control == nil || b.ShardState.Control.Phase == "committed" {
		return false
	}
	return e.ShouldTimeout(b.ShardState.Leader, round, x.id, a.since, a.signed, a.previous)
}
