package storage_test

import (
	"bytes"
	"fmt"
	"slices"
	"sort"
	"testing"

	"github.com/stretchr/testify/require"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	"github.com/unicitynetwork/bft-core/core/epoch/rules"
	"github.com/unicitynetwork/bft-core/core/epoch/rules/fence"
	rulesupport "github.com/unicitynetwork/bft-core/core/epoch/rules/support"
	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	handoffview "github.com/unicitynetwork/bft-core/core/handoff/view"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
)

// supportControl is one RuleSupport control of the given commitments (in the order given).
func supportControl(f *vxFixture, cs []rulesupport.SupportCommitment) rctypes.PosControl {
	var out []rctypes.SupportCommitment
	for _, c := range cs {
		out = append(out, rctypes.SupportCommitment{Network: c.Network, StakingID: c.StakingID, Generation: c.Generation, RootKeyHash: c.RootKeyHash,
			BindingRef: c.BindingRef, RuleID: c.RuleID, ReleaseDigest: c.ReleaseDigest, Sig: c.Sig})
	}
	return rctypes.PosControl{Registry: true, Network: vxNetwork, ChainID: f.dep.ChainID, Custody: f.dep.Registry, OrderingEpoch: 1, OrderingRound: 11,
		Op: rctypes.OpRuleSupport, Support: out}
}

// commitmentsOf are the commitments of the members for the rules, strictly ascending by (stakingID, ruleId) as a control orders them.
func commitmentsOf(f *vxFixture, members []assignment.Identity, rules []rules.Activation) []rulesupport.SupportCommitment {
	var cs []rulesupport.SupportCommitment
	for _, m := range members {
		for _, r := range rules {
			cs = append(cs, f.commitment(m, r.RuleID))
		}
	}
	sort.Slice(cs, func(i, j int) bool {
		if c := bytes.Compare(cs[i].StakingID, cs[j].StakingID); c != 0 {
			return c < 0
		}
		return bytes.Compare(cs[i].RuleID, cs[j].RuleID) < 0
	})
	return cs
}

// bft-core#1398 (astra r3, P1): before any activation, block validity is exactly the previous validator's. On a chain that never opted in
// (no genesis entry, a governance schedule), 65 valid commitments (several members over fewer than 65 rules) in ONE RuleSupport control are
// refused, as the previous per-control bound of 64 refused them; the same commitments in two controls are accepted, as they were. The
// frozen block-validity bounds the opt-in must not move are pinned here too.
func TestPreActivationRuleSupportValidityIsTheLegacyOne(t *testing.T) {
	require.Equal(t, 64, rctypes.MaxRuleSupportCommitments)
	require.Equal(t, 64, rules.MaxActivations)
	require.Equal(t, 1024, handoffview.MaxSupportRefs)
	require.Equal(t, 1024, handoffview.MaxSupportFresh)

	f := newVXFixture(t)
	for i := uint64(1); i <= 17; i++ {
		f.schedule = append(f.schedule, rules.Activation{RuleID: rules.RuleID(fmt.Sprintf("rule-%d", i)), ReleaseDigest: vrword.Keccak([]byte("release")),
			RootEpoch: 9, State: rules.ActActive, ChangeID: i})
	}
	require.Zero(t, rules.GenesisActivations(f.schedule), "a chain that never opted in")
	cs := commitmentsOf(f, f.k, f.schedule)
	require.GreaterOrEqual(t, len(cs), 65)
	cs = cs[:65] // 65 distinct (member, rule) pairs over 17 rules
	g := f.genesis()
	_, err := f.exec(g, f.block(g, 11, 1_010, nil, supportControl(f, cs)))
	require.Error(t, err, "one control of 65 commitments is refused, before as now")
	batches := slices.Collect(slices.Chunk(cs, rctypes.MaxRuleSupportCommitments))
	require.Len(t, batches, 2)
	require.Len(t, batches[0], 64)
	b := f.must(g, f.block(g, 11, 1_010, nil, supportControl(f, batches[0]), supportControl(f, batches[1])))
	require.Len(t, rootState(t, b).Support.Entries, 65)
}

// After the opt-in, a full schedule (the latched genesis rule and 64 governance rules) has 65 rules one member may support: the support is
// ordered as two controls within the frozen per-control bound, and the durable table holds all 65 rules of that member.
func TestOptedInSupportOfAFullScheduleIsTwoControls(t *testing.T) {
	f := newVXFixture(t)
	f.schedule = []rules.Activation{{RuleID: rules.RuleID(vrrules.FreezeCommitExpiryRule), ReleaseDigest: vrword.Keccak([]byte("release")),
		RootEpoch: 1, State: rules.ActLatched}}
	for i := uint64(1); i <= rules.MaxActivations; i++ {
		f.schedule = append(f.schedule, rules.Activation{RuleID: rules.RuleID(fmt.Sprintf("rule-%d", i)), ReleaseDigest: vrword.Keccak([]byte("release")),
			RootEpoch: 9, State: rules.ActActive, ChangeID: i})
	}
	require.Equal(t, 1, rules.GenesisActivations(f.schedule))
	cs := commitmentsOf(f, f.k[:1], f.schedule)
	require.Len(t, cs, rulesupport.SupportRules)
	g := f.genesis()
	_, err := f.exec(g, f.block(g, 11, 1_010, nil, supportControl(f, cs)))
	require.Error(t, err, "the per-control bound is frozen after the opt-in too")
	batches := slices.Collect(slices.Chunk(cs, rctypes.MaxRuleSupportCommitments))
	require.Len(t, batches, 2)
	controls := make([]rctypes.PosControl, len(batches))
	for i, batch := range batches {
		controls[i] = supportControl(f, batch)
	}
	b := f.must(g, f.block(g, 11, 1_010, nil, controls...))
	table := rootState(t, b).Support
	require.Len(t, table.Entries, rulesupport.SupportRules, "one member's support of all 65 rules")
	_, err = table.Encode()
	require.NoError(t, err)
}
