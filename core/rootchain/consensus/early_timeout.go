package consensus

import (
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/leader"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
)

// Owned by the manager loop. A restart, new epoch or recovered state starts
// a full observation window even when the parent already shows omissions.
type leaderActivity struct {
	since  uint64
	signed map[string]uint64
}

func (x *ConsensusManager) resetLeaderActivity() {
	if _, ok := x.leaderSelector.(*leader.EpochReputation); ok {
		x.activity = &leaderActivity{since: x.pacemaker.GetCurrentRound(), signed: make(map[string]uint64)}
	}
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
	qc := x.blockStore().GetHighQc()
	if qc == nil {
		return false
	}
	b, err := x.blockStore().Block(qc.GetRound())
	if err != nil || storage.CheckQcOfBlock(qc, b) != nil || b.ShardState.Control == nil || b.ShardState.Control.Phase == "committed" {
		return false
	}
	return e.ShouldTimeout(b.ShardState.Leader, round, x.id, x.activity.since, x.activity.signed)
}
