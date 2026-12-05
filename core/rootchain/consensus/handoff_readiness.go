package consensus

import (
	"time"

	"github.com/unicitynetwork/bft-core/core/epoch/format"
	handoffview "github.com/unicitynetwork/bft-core/core/handoff/view"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
)

type operatorReadiness struct {
	grace     handoffview.ReadinessGrace
	context   q3format.ReceiptContext
	result    q3format.ReadinessResult
	hasQuorum bool
}

func (r *operatorReadiness) mayPropose(wait time.Duration) bool {
	return !r.hasQuorum || r.grace.MayPropose(r.context, time.Now(), wait, r.result)
}

// operatorReadinessTally records timing only for an already admitted plan.
// The exact recovery route checks its authorization before registering a plan.
func (x *ConsensusManager) operatorReadinessTally(plan abdrc.HandoffApprovalMsg) (ctx q3format.ReceiptContext, result q3format.ReadinessResult, err error) {
	project, err := x.VRReadinessProjection()
	if err != nil || project == nil {
		return
	}
	if len(plan.Receipts) == 0 {
		if _, exactRecovery := isRecoveryPlan(plan); !exactRecovery {
			err = ErrHandoffApproval
		}
		return
	}
	if len(plan.Candidate) != len(ctx.CandidateDigest) {
		return ctx, result, ErrHandoffApproval
	}
	body, err := q3format.DecodeBody(plan.Body)
	if err != nil {
		return ctx, result, err
	}
	ctx = q3format.ContextFor(body, plan.Attempt, [32]byte(plan.Candidate))
	roster, err := project(body, ctx, plan.CandidatePreimage)
	if err != nil {
		return ctx, result, err
	}
	if roster == nil {
		return ctx, result, q3format.ErrReadinessRoster
	}
	receipts, err := q3format.DecodeReceipts(plan.Receipts)
	if err != nil {
		return ctx, result, err
	}
	result, err = q3format.VerifyReadinessQuorum(body, ctx, receipts, *roster)
	return ctx, result, err
}

func (x *ConsensusManager) proposableOperatorIntent(attempt uint64) *abdrc.HandoffApprovalMsg {
	x.handoffMu.Lock()
	defer x.handoffMu.Unlock()
	if x.handoffIntent == nil || x.handoffIntent.Attempt != attempt || !x.handoffReady.mayPropose(x.ReadinessGraceDuration()) {
		return nil
	}
	plan := *x.handoffIntent
	return &plan
}

// ReadinessGraceDuration is the local proposer delay of the genesis profile.
func (x *ConsensusManager) ReadinessGraceDuration() time.Duration {
	if x.blockStore() != nil {
		if registry := x.VRServices(); registry != nil {
			return handoffview.ReadinessGraceForCadence(registry.Deployment.GenesisCadenceSeconds)
		}
	}
	return handoffview.TestnetReadinessGrace
}
