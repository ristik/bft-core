package q3format

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/core/epoch/trust"
	"github.com/unicitynetwork/bft-core/core/quorumweight"
	"github.com/unicitynetwork/bft-go-base/types"
)

func feasibilityCase(root, shard []uint64, policy quorumweight.RequestPolicy) (trust.WeightSet, ReadinessShard) {
	members := make(trust.WeightSet, len(root))
	s := ReadinessShard{Policy: policy}
	for i, w := range root {
		id := fmt.Sprintf("r%d", i)
		members[i] = trust.Member{NodeID: id, Weight: w}
		s.Bindings = append(s.Bindings, ReadinessBinding{RootID: id, Validator: &types.NodeInfo{NodeID: fmt.Sprintf("e%d", i), Stake: shard[i]}})
	}
	return members, s
}

// #1511 part A's examples: root weights 4,4,1,1 give Q = 7 and F = 3, and the two lightest members can block a three-key majority of four unit
// seats; mirrored weights, and four equal seats, can't be blocked.
func TestElectionFeasibility(t *testing.T) {
	for name, c := range map[string]struct {
		root, shard []uint64
		policy      quorumweight.RequestPolicy
		ok          bool
	}{
		"four equal seats":                      {[]uint64{1, 1, 1, 1}, []uint64{1, 1, 1, 1}, quorumweight.PolicyUnit, true},
		"4,4,1,1 over four unit seats":          {[]uint64{4, 4, 1, 1}, []uint64{1, 1, 1, 1}, quorumweight.PolicyUnit, false},
		"4,4,1,1 mirrored":                      {[]uint64{4, 4, 1, 1}, []uint64{4, 4, 1, 1}, quorumweight.PolicyEVMWeighted, true},
		"light roots hold the heavy shard keys": {[]uint64{4, 4, 1, 1}, []uint64{1, 1, 4, 4}, quorumweight.PolicyEVMWeighted, false},
		"one heavy shard key on a light root":   {[]uint64{3, 3, 3, 1}, []uint64{1, 1, 1, 7}, quorumweight.PolicyEVMWeighted, false},
		"the same key on a heavy root":          {[]uint64{7, 1, 1, 1}, []uint64{7, 1, 1, 1}, quorumweight.PolicyEVMWeighted, true},
		"seven equal seats":                     {[]uint64{1, 1, 1, 1, 1, 1, 1}, []uint64{1, 1, 1, 1, 1, 1, 1}, quorumweight.PolicyUnit, true},
		"a single member":                       {[]uint64{5}, []uint64{5}, quorumweight.PolicyEVMWeighted, true},
	} {
		members, shard := feasibilityCase(c.root, c.shard, c.policy)
		err := feasible(members, shard)
		if c.ok {
			require.NoError(t, err, name)
		} else {
			require.ErrorIs(t, err, ErrRosterInfeasible, name)
		}
	}
}

// Every mirrored roster passes: members of root weight at most F hold shard weight at most F, which is below every majority's complement.
func TestMirroredRostersAreAlwaysFeasible(t *testing.T) {
	weights := []uint64{1, 2, 3, 5, 8, 13, 21, 34, 55, 89, 144, 233, 377, 610, 987, 1597}
	for n := 1; n <= len(weights); n++ {
		members, shard := feasibilityCase(weights[:n], weights[:n], quorumweight.PolicyEVMWeighted)
		require.NoError(t, feasible(members, shard), "%d members", n)
	}
}
