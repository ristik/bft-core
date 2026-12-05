package q3format

import (
	"cmp"
	"errors"
	"fmt"
	"slices"

	"github.com/unicitynetwork/bft-core/core/epoch/trust"
	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	"github.com/unicitynetwork/bft-core/core/quorumweight"
	"github.com/unicitynetwork/bft-core/core/weightvalidation"
	"github.com/unicitynetwork/bft-go-base/types"
)

var (
	// ErrReadinessRoster is a missing or inconsistent authenticated roster projection.
	ErrReadinessRoster = errors.New("q3format: invalid readiness roster")
	// ErrReadinessVeto reports a coupled shard majority that the root fault budget can prevent.
	ErrReadinessVeto = errors.New("q3format: root fault budget can prevent shard readiness")
	// ErrReadinessQuorum reports a valid receipt set below a required threshold.
	ErrReadinessQuorum = errors.New("q3format: readiness quorum not reached")
)

// ReadinessRoster is derived from the validated candidate and authenticated assignments.
// The caller must distinguish root-only changes from a missing coupled shard projection.
type ReadinessRoster struct {
	RootOnly bool
	Shards   []ReadinessShard
}

// ReadinessShard projects the installed policy and the complete roster of a coupled shard.
// Independent shards are outside this projection and keep their own authorization rules.
type ReadinessShard struct {
	ID       types.PartitionShardID
	Policy   quorumweight.RequestPolicy
	Bindings []ReadinessBinding
}

// ReadinessBinding binds a member of the root body to one installed shard validator.
type ReadinessBinding struct {
	RootID    string
	Validator *types.NodeInfo
}

// ReadinessWeight reports signed weight against the full roster.
type ReadinessWeight struct {
	Signed, Total, Threshold uint64
}

// ReadinessResult reports the verified signers and their weight in each roster.
type ReadinessResult struct {
	Signers []string
	Root    ReadinessWeight
	Shards  map[types.PartitionShardID]ReadinessWeight
}

// VerifyReadinessQuorum verifies an entire node-ID-ordered receipt set for the quorum profile.
// Wire evidence must first pass DecodeReceipts.
// A valid set below a threshold returns its tally and ErrReadinessQuorum. All other
// errors return an empty result. Recovery authorization is checked by the caller.
func VerifyReadinessQuorum(b BodyV3, c ReceiptContext, receipts []Receipt, roster ReadinessRoster) (ReadinessResult, error) {
	members, seen, err := verifyReceiptSigners(b, c, receipts, true)
	if err != nil {
		return ReadinessResult{}, err
	}
	var result ReadinessResult
	result.Root.Threshold = b.RootThreshold
	for _, m := range b.Members {
		result.Root.Total, err = quorumweight.Add(result.Root.Total, m.Weight)
		if err != nil {
			return ReadinessResult{}, err
		}
	}
	for _, r := range receipts {
		result.Signers = append(result.Signers, r.NodeID)
		result.Root.Signed, err = quorumweight.Add(result.Root.Signed, members[r.NodeID].Weight)
		if err != nil {
			return ReadinessResult{}, err
		}
	}
	if roster.RootOnly != (len(roster.Shards) == 0) {
		return ReadinessResult{}, ErrReadinessRoster
	}
	faultBudget := result.Root.Total - result.Root.Threshold
	insufficient := result.Root.Signed < result.Root.Threshold
	if len(roster.Shards) > 0 {
		result.Shards = make(map[types.PartitionShardID]ReadinessWeight, len(roster.Shards))
	}
	for _, shard := range roster.Shards {
		if _, duplicate := result.Shards[shard.ID]; duplicate {
			return ReadinessResult{}, fmt.Errorf("%w: duplicate shard %v", ErrReadinessRoster, shard.ID)
		}
		weight, err := shardReadiness(shard, members, seen, faultBudget)
		if err != nil {
			return ReadinessResult{}, fmt.Errorf("shard %v: %w", shard.ID, err)
		}
		result.Shards[shard.ID] = weight
		insufficient = insufficient || weight.Signed < weight.Threshold
	}
	if insufficient {
		return result, ErrReadinessQuorum
	}
	return result, nil
}

type coupledWeight struct {
	root, shard uint64
}

func shardReadiness(shard ReadinessShard, members map[string]trust.Member, seen map[string]struct{}, faultBudget uint64) (ReadinessWeight, error) {
	// The genesis coupling profile's member ceiling also bounds exact enumeration
	// for a weighted shard, irrespective of how large quantized weights become.
	if shard.ID.PartitionID == 0 || len(shard.Bindings) == 0 || len(shard.Bindings) > assignment.B1MaxValidators {
		return ReadinessWeight{}, ErrReadinessRoster
	}
	if shard.Policy != quorumweight.PolicyUnit && shard.Policy != quorumweight.PolicyEVMWeighted {
		return ReadinessWeight{}, ErrReadinessRoster
	}
	linked := make(map[string]struct{}, len(shard.Bindings))
	nodes := make([]*types.NodeInfo, 0, len(shard.Bindings))
	weights := make([]coupledWeight, 0, len(shard.Bindings))
	var result ReadinessWeight
	for _, binding := range shard.Bindings {
		root, ok := members[binding.RootID]
		if _, dup := linked[binding.RootID]; dup || !ok || binding.Validator == nil {
			return ReadinessWeight{}, fmt.Errorf("%w: root binding %q", ErrReadinessRoster, binding.RootID)
		}
		weight := binding.Validator.Stake
		if shard.Policy == quorumweight.PolicyUnit && weight != 1 {
			return ReadinessWeight{}, fmt.Errorf("%w: unit shard key has weight %d", ErrReadinessRoster, weight)
		}
		linked[binding.RootID] = struct{}{}
		nodes = append(nodes, binding.Validator)
		weights = append(weights, coupledWeight{root.Weight, weight})
		if _, signed := seen[binding.RootID]; signed {
			var err error
			result.Signed, err = quorumweight.Add(result.Signed, weight)
			if err != nil {
				return ReadinessWeight{}, err
			}
		}
	}
	var err error
	// Validate keys and distinctness for both policies. Unit weights were checked above.
	result.Total, err = weightvalidation.Nodes(nodes, weightvalidation.RoleEVM, weightvalidation.ModeWeighted)
	if err != nil {
		return ReadinessWeight{}, fmt.Errorf("%w: %w", ErrReadinessRoster, err)
	}
	result.Threshold, err = quorumweight.MajorityThreshold(result.Total)
	if err != nil {
		return ReadinessWeight{}, err
	}
	loss := result.Total - result.Threshold + 1
	canBlock := false
	if shard.Policy == quorumweight.PolicyUnit {
		canBlock = unitLossWithinBudget(weights, int(loss), faultBudget)
	} else {
		canBlock = weightedLossWithinBudget(weights, faultBudget, loss)
	}
	if canBlock {
		return ReadinessWeight{}, ErrReadinessVeto
	}
	return result, nil
}

func unitLossWithinBudget(weights []coupledWeight, seats int, budget uint64) bool {
	slices.SortFunc(weights, func(a, b coupledWeight) int { return cmp.Compare(a.root, b.root) })
	for _, w := range weights[:seats] {
		if w.root > budget {
			return false
		}
		budget -= w.root
	}
	return true
}

func weightedLossWithinBudget(weights []coupledWeight, budget, loss uint64) bool {
	for i, w := range weights {
		if w.root > budget {
			continue
		}
		if w.shard >= loss || weightedLossWithinBudget(weights[i+1:], budget-w.root, loss-w.shard) {
			return true
		}
	}
	return false
}
