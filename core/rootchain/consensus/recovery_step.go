package consensus

import (
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
)

// A moving target may outrun every reply. Use the highest certified position
// the reply can replay below it, provided that position advances the commit.
func (x *ConsensusManager) recoveryGoal(target recoveryTarget, state *abdrc.StateMsg) (*drctypes.QuorumCert, bool) {
	h := state.CommittedHead
	store := x.blockStore()
	floor := store.CommittedRound()
	if target.lock || x.recovery.timer != nil && x.recovery.requested == 0 || h.GetRound() >= target.qc.GetRound() || state.CanRecoverToRound(target.qc.GetRound()) == nil {
		return target.qc, false
	}
	goal := h.CommitQc
	if state.CanRecoverToRound(goal.GetRound()) != nil {
		goal = h.Qc
	}
	for _, b := range state.Pending {
		qc := b.Qc
		if qc.GetRound() > goal.GetRound() && qc.GetRound() < target.qc.GetRound() && state.CanRecoverToRound(qc.GetRound()) == nil {
			goal = qc
		}
	}
	if goal.GetRound() >= target.qc.GetRound() || max(h.GetRound(), goal.GetCommitRound()) <= floor || max(goal.GetRound(), h.CommitQc.GetRound()) < store.GetHighQc().GetRound() {
		return target.qc, false
	}
	lock, err := x.safety.storage.GetHighestQcRound()
	if err != nil || max(goal.GetRound(), h.CommitQc.GetRound()) < lock {
		return target.qc, false
	}
	return goal, true
}
