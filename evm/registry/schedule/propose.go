package vrschedule

import (
	"log/slog"

	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-core/monitoring"
)

// ProposeRecords orders the handoff of the leader's verified plan. The root supplies the view checks and cached witness for that parent.
func (v *Service) ProposeRecords(round uint64, parent *storage.ExecutedBlock, log *slog.Logger,
	build func(PreparePlan) (LeaderStep, error), allow func(PreparePlan) bool) ([][]byte, error) {
	if parent.ShardState.Control == nil {
		return nil, nil
	}
	plan, ok := v.Plan()
	if !ok {
		return nil, nil
	}
	step, err := build(plan)
	if err != nil {
		log.Warn("VR handoff: no handoff record ordered", "round", round, "attempt", plan.Attempt, "error", err)
		return nil, nil
	}
	if len(step.Records) != 2 {
		log.Debug("VR handoff: no handoff record ordered", "round", round, "reason", step.Reason)
		return nil, nil
	}
	if !allow(plan) {
		return nil, nil
	}
	log.Info("VR handoff: ordering the handoff", "round", round, "attempt", plan.Attempt, "view", plan.Certificate.Assembly.Slot,
		"companionBytes", len(step.Records[1]), monitoring.Event(monitoring.EvVRHandoffOrdering))
	return step.Records, nil
}
