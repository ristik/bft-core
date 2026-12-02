package vrschedule

import (
	"log/slog"

	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-core/monitoring"
)

// ProposeRecords orders the leader's next record from its verified plan or prepared
// certificate. The root supplies the view checks and cached witness for that parent.
func (v *Service) ProposeRecords(round uint64, parent *storage.ExecutedBlock, log *slog.Logger,
	build func(PreparePlan) (LeaderStep, error), allow func(LeaderStep, PreparePlan) bool) ([][]byte, error) {
	if parent.ShardState.Control == nil {
		return nil, nil
	}
	plan, ok := v.Plan()
	if parent.ShardState.Control.Phase == "prepared" || parent.ShardState.Control.Phase == "endorsed" {
		plan, ok = v.Prepared()
	}
	if !ok {
		return nil, nil
	}
	step, err := build(plan)
	if err != nil {
		log.Warn("VR handoff: no handoff record ordered", "round", round, "attempt", plan.Attempt, "error", err)
		return nil, nil
	}
	if step.Kind == "" {
		if step.Reason == ReasonOtherBody {
			// review #1188 B13: this root's I-RET certificate is of another view's body than the committed Prepare's; only roots holding
			// the prepared body order its Freeze
			log.Info("VR handoff: the prepared body is not this root's certificate; another leader orders its Freeze", "round", round,
				"attempt", plan.Attempt)
			return nil, nil
		}
		log.Debug("VR handoff: no handoff record ordered", "round", round, "reason", step.Reason)
		return nil, nil
	}
	if !allow(step, plan) {
		return nil, nil
	}
	log.Info("VR handoff: ordering the "+step.Kind, "round", round, "attempt", plan.Attempt, "view", plan.Certificate.Assembly.Slot, monitoring.Event(monitoring.EvVRHandoffOrdering))
	return step.Records, nil
}
