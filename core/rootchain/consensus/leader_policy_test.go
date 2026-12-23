package consensus

import (
	"errors"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-go-base/types"

	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/leader"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/trustbase"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/votesig"
	test "github.com/unicitynetwork/bft-core/internal/testutils/peer"
)

type fakePolicies struct {
	policy string
	err    error
	asked  []uint64
}

func (f *fakePolicies) LeaderPolicy(epoch uint64) (string, error) {
	f.asked = append(f.asked, epoch)
	return f.policy, f.err
}

func policyCommittee(t *testing.T, weights ...uint64) []*types.NodeInfo {
	t.Helper()
	ids := test.GeneratePeerIDs(t, len(weights))
	names := make([]string, len(ids))
	for i, id := range ids {
		names[i] = id.String()
	}
	sort.Strings(names)
	nodes := make([]*types.NodeInfo, len(weights))
	for i := range weights {
		nodes[i] = &types.NodeInfo{NodeID: names[i], Stake: weights[i]}
	}
	return nodes
}

// Nothing is active: the legacy selector is built, once, for the epoch that was asked for.
func TestEpochLeaderLegacyPolicyKeepsTheLegacySelector(t *testing.T) {
	nodes := policyCommittee(t, 1, 1, 1, 1)
	built := 0
	want, err := newBootstrapLeader(&bootstrapLeader{}, 5, nodes)
	require.NoError(t, err)
	policies := &fakePolicies{policy: trustbase.LeaderPolicyLegacy}
	got, err := newEpochLeader(policies, 3, 5, nodes, func() (Leader, error) { built++; return want, nil }, nil)
	require.NoError(t, err)
	require.Same(t, want, got)
	require.Equal(t, 1, built)
	require.Equal(t, []uint64{3}, policies.asked)
}

// Unit weights under root-wrr-v1 reproduce today's handoff schedule exactly: the golden sequence is the rotation members
// 0,1,2,3,... from the start round, the same leaders newBootstrapLeader returns for every round of the epoch.
func TestEpochLeaderUnitWeightsReproduceTheLegacyHandoffSchedule(t *testing.T) {
	nodes := policyCommittee(t, 1, 1, 1, 1)
	const start = 40
	legacy, err := newBootstrapLeader(&bootstrapLeader{}, start, nodes)
	require.NoError(t, err)
	got, err := newEpochLeader(&fakePolicies{policy: trustbase.LeaderPolicyWeightedV1}, 2, start, nodes,
		func() (Leader, error) {
			t.Fatal("the legacy selector is not built for an activated epoch")
			return nil, nil
		}, nil)
	require.NoError(t, err)
	require.IsType(t, &leader.Weighted{}, got)
	for r := uint64(start); r < start+101; r++ {
		a, err := legacy.GetLeaderForRound(r)
		require.NoError(t, err)
		b, err := got.GetLeaderForRound(r)
		require.NoError(t, err)
		require.Equal(t, a, b, "round %d", r)
	}
	// golden: the canonical order, repeated
	for i := uint64(0); i < 12; i++ {
		id, err := got.GetLeaderForRound(start + i)
		require.NoError(t, err)
		require.Equal(t, nodes[i%4].NodeID, id.String())
	}
}

// A restart (or a second construction from the same authenticated inputs) yields the same schedule whatever the first
// instance was asked, and the heavy committee differs from the legacy rotation, so the dispatch is not a no-op.
func TestEpochLeaderRestartReplaysTheSameSchedule(t *testing.T) {
	nodes := policyCommittee(t, 6, 1, 1, 1)
	policies := &fakePolicies{policy: trustbase.LeaderPolicyWeightedV1}
	build := func() Leader {
		l, err := newEpochLeader(policies, 4, 17, nodes, func() (Leader, error) { return nil, errors.New("legacy") }, nil)
		require.NoError(t, err)
		return l
	}
	live := build()
	for r := uint64(17); r < 17+60; r += 7 { // a live node sees an uneven sample of rounds
		_, err := live.GetLeaderForRound(r)
		require.NoError(t, err)
	}
	restarted := build()
	legacy, err := newBootstrapLeader(&bootstrapLeader{}, 17, nodes)
	require.NoError(t, err)
	differs := false
	for r := uint64(17 + 80); r >= 17; r-- {
		a, err := live.GetLeaderForRound(r)
		require.NoError(t, err)
		b, err := restarted.GetLeaderForRound(r)
		require.NoError(t, err)
		require.Equal(t, a, b, "round %d", r)
		if l, _ := legacy.GetLeaderForRound(r); l != a {
			differs = true
		}
	}
	require.True(t, differs, "the weighted schedule is not the unit rotation")
}

func TestEpochLeaderRefusesWithoutFallback(t *testing.T) {
	nodes := policyCommittee(t, 1, 1, 1)
	legacy := func() (Leader, error) { t.Fatal("no fallback to the legacy selector"); return nil, nil }

	sentinel := errors.New("no history")
	_, err := newEpochLeader(&fakePolicies{err: sentinel}, 2, 5, nodes, legacy, nil)
	require.ErrorIs(t, err, sentinel, "missing policy history")

	_, err = newEpochLeader(&fakePolicies{policy: "root-wrr-v9"}, 2, 5, nodes, legacy, nil)
	require.ErrorIs(t, err, ErrLeaderPolicy, "unknown policy")

	weighted := &fakePolicies{policy: trustbase.LeaderPolicyWeightedV1}
	_, err = newEpochLeader(weighted, 2, 0, nodes, legacy, nil)
	require.ErrorIs(t, err, leader.ErrInvalidStart)
	_, err = newEpochLeader(weighted, 2, 5, nil, legacy, nil)
	require.ErrorIs(t, err, leader.ErrNoMembers)
	zero := policyCommittee(t, 1, 0, 1)
	_, err = newEpochLeader(weighted, 2, 5, zero, legacy, nil)
	require.ErrorIs(t, err, leader.ErrInvalidWeight)
}

type fakeSigning struct {
	cfg votesig.Config
	err error
}

func (f fakeSigning) SigningConfig(uint64) (votesig.Config, error) { return f.cfg, f.err }

// The policy's one constructor, and rev's conditions on it: only under the handoff profile, where votes are weighed by stake, with an
// anchor's genesis to bind the ring to, and only under scheme 2, where a QC's signature keys are verified voters.
func TestEpochLeaderReputationConditions(t *testing.T) {
	nodes := policyCommittee(t, 3, 2, 2, 2, 2)
	trust := &types.RootTrustBaseV1{RootNodes: nodes, QuorumThreshold: 8}
	anchor := &rctypes.EpochAnchor{GenesisID: make([]byte, 32), Epoch: 2, Slot: 39, StateRoot: make([]byte, 32)}
	store := func() leaderHeads { return nil }
	scheme2 := fakeSigning{cfg: votesig.Config{Scheme: votesig.SchemeDomainBound}}
	policies := &fakePolicies{policy: trustbase.LeaderPolicyReputationV2}
	build := func(profile uint64, a *rctypes.EpochAnchor, signing signingConfigs) func() (Leader, error) {
		return func() (Leader, error) { return reputationLeader(profile, a, trust, signing, store) }
	}
	got, err := newEpochLeader(policies, 2, 40, nodes, nil, build(storage.ProfileHandoff, anchor, scheme2))
	require.NoError(t, err)
	require.IsType(t, &leader.EpochReputation{}, got)

	_, err = newEpochLeader(policies, 2, 40, nodes, nil, build(storage.ProfileLegacy, anchor, scheme2))
	require.ErrorIs(t, err, ErrReputationProfile, "votes count one each outside the handoff profile")
	_, err = newEpochLeader(policies, 1, 1, nodes, nil, build(storage.ProfileHandoff, nil, scheme2))
	require.ErrorIs(t, err, ErrReputationProfile, "the genesis epoch has no anchor")
	_, err = newEpochLeader(policies, 2, 40, nodes, nil, build(storage.ProfileHandoff, anchor, fakeSigning{cfg: votesig.Config{Scheme: votesig.SchemeLegacy}}))
	require.ErrorIs(t, err, ErrReputationScheme, "scheme 1 QCs can carry unverified signature keys")
	sentinel := errors.New("no history")
	_, err = newEpochLeader(policies, 2, 40, nodes, nil, build(storage.ProfileHandoff, anchor, fakeSigning{err: sentinel}))
	require.ErrorIs(t, err, sentinel, "an unknown scheme is not assumed")
}

type fixedHead struct {
	round uint64
	ring  *rctypes.LeaderState
}

func (f fixedHead) LeaderHead() (uint64, *rctypes.LeaderState, bool) { return f.round, f.ring, false }

// The stake threshold reaches the selector as its sample quorum: on 3,2,2,2,2 with threshold 8, a sample of weight 7 is invalid and one of
// weight 8 schedules.
func TestReputationLeaderJudgesASampleByTheStakeThreshold(t *testing.T) {
	nodes := policyCommittee(t, 3, 2, 2, 2, 2)
	trust := &types.RootTrustBaseV1{RootNodes: nodes, QuorumThreshold: 8}
	anchor := &rctypes.EpochAnchor{GenesisID: make([]byte, 32), Epoch: 2, Slot: 39, StateRoot: make([]byte, 32)}
	ordered := slices.Clone(nodes)
	slices.SortFunc(ordered, func(a, b *types.NodeInfo) int { return strings.Compare(a.NodeID, b.NodeID) })
	bitmap := func(wantHeavy bool, lights int) []byte {
		var b byte
		for i, n := range ordered {
			if n.Stake == 3 && wantHeavy {
				b |= 1 << i
			}
			if n.Stake == 2 && lights > 0 {
				b |= 1 << i
				lights--
			}
		}
		return []byte{b}
	}
	const round = uint64(1000)
	lookup := func(voters []byte) (peer.ID, error) {
		ring, err := rctypes.NewLeaderState(anchor.GenesisID, anchor.Epoch, anchor.Slot+1, 5, anchor.Slot+1)
		require.NoError(t, err)
		ring, err = ring.Next(round, voters, 1)
		require.NoError(t, err)
		l, err := reputationLeader(storage.ProfileHandoff, anchor, trust, fakeSigning{cfg: votesig.Config{Scheme: votesig.SchemeDomainBound}},
			func() leaderHeads { return fixedHead{round: round, ring: ring} })
		require.NoError(t, err)
		return (leader.CommittingVoteReputation{EpochReputation: l.(*leader.EpochReputation)}).GetLeaderForRound(round + 24)
	}
	_, err := lookup(bitmap(true, 2)) // 3+2+2
	require.ErrorIs(t, err, leader.ErrInvalidSample, "weight 7 of threshold 8")
	got, err := lookup(bitmap(false, 4)) // 2+2+2+2
	require.NoError(t, err, "weight 8")
	require.NotEmpty(t, got)
}

func TestTrustLeaderInputs(t *testing.T) {
	nodes := policyCommittee(t, 1, 1, 1, 1)
	for name, tc := range map[string]struct {
		policy string
		want   bool
	}{"committing vote": {trustbase.LeaderPolicyReputationV1, true}, "reputation": {trustbase.LeaderPolicyReputationV2, true}, "weighted": {trustbase.LeaderPolicyWeightedV1, false}, "legacy": {trustbase.LeaderPolicyLegacy, false}} {
		committee, reputation, err := trustLeaderInputs{store: &fakeInputStore{fakePolicies: fakePolicies{policy: tc.policy}, nodes: nodes}}.LeaderCommittee(2)
		require.NoError(t, err, name)
		require.Equal(t, tc.want, reputation, name)
		if tc.want {
			require.True(t, slices.IsSorted(committee), "canonical order, whatever the trust base's")
			require.Len(t, committee, 4)
		} else {
			require.Empty(t, committee, name)
		}
	}
	sentinel := errors.New("no history")
	_, _, err := trustLeaderInputs{store: &fakeInputStore{fakePolicies: fakePolicies{err: sentinel}}}.LeaderCommittee(2)
	require.ErrorIs(t, err, sentinel)
}

type fakeInputStore struct {
	fakePolicies
	nodes []*types.NodeInfo
}

func (f *fakeInputStore) GetByEpoch(uint64) (*types.RootTrustBaseV1, error) {
	reversed := slices.Clone(f.nodes)
	slices.SortFunc(reversed, func(a, b *types.NodeInfo) int { return strings.Compare(b.NodeID, a.NodeID) })
	return &types.RootTrustBaseV1{RootNodes: reversed}, nil
}

func TestQualitySchedulePolicyBootstrapOracle(t *testing.T) {
	nodes := policyCommittee(t, 1, 1, 1, 1)
	ring, err := rctypes.NewLeaderState(make([]byte, 32), 2, 10, 4, 14)
	require.NoError(t, err)
	inputs := trustLeaderInputs{quality: &qualityScheduleCache{}}
	// Independent oracle from the reviewed combined schedule. In particular,
	// the last missed round on the 14 -> 16 edge belongs to rank 3 under v2,
	// and the successful collector to rank 1.
	for _, tc := range []struct {
		policy string
		ranks  [3]int
	}{{trustbase.LeaderPolicyReputationV1, [3]int{0, 1, 2}}, {trustbase.LeaderPolicyReputationV2, [3]int{0, 3, 1}}} {
		t.Run(tc.policy, func(t *testing.T) {
			root := storage.QualityRoot{Policy: tc.policy, Members: nodes, Quorum: 3}
			live, err := newEpochLeader(&fakePolicies{policy: tc.policy}, ring.Epoch, ring.Start, nodes, nil, func() (Leader, error) {
				return leader.NewEpochReputation(ring.Genesis, ring.Epoch, ring.Start, root.Quorum, nodes, func() (leader.LeaderHead, error) {
					return leader.LeaderHead{Round: 14, State: ring}, nil
				})
			})
			require.NoError(t, err)
			for i, rank := range tc.ranks {
				round := uint64(14 + i)
				want := nodes[rank].NodeID
				got, err := live.GetLeaderForRound(round)
				require.NoError(t, err)
				require.Equal(t, want, got.String())
				branch, err := inputs.QualityLeader(root, ring, round)
				require.NoError(t, err)
				require.Equal(t, want, branch)
			}
		})
	}
}

func TestQualityScheduleUsesExistingBranchSelector(t *testing.T) {
	nodes := policyCommittee(t, 2, 2, 2, 1, 1)
	genesis := make([]byte, 32)
	genesis[0] = 1
	ring, err := rctypes.NewLeaderState(genesis, 2, 10, 5, 10)
	require.NoError(t, err)
	names := make([]string, len(nodes))
	for i, n := range nodes {
		names[i] = n.NodeID
	}
	for r := uint64(11); r < 60; r++ {
		bitmap, err := rctypes.LeaderBitmap(names, names)
		require.NoError(t, err)
		ring, err = ring.Next(r, bitmap, r%5+1)
		require.NoError(t, err)
	}
	inputs := trustLeaderInputs{quality: &qualityScheduleCache{}}
	for _, policy := range []string{trustbase.LeaderPolicyReputationV1, trustbase.LeaderPolicyReputationV2} {
		t.Run(policy, func(t *testing.T) {
			root := storage.QualityRoot{Policy: policy, Members: nodes, Quorum: 6}
			const headRound = 59
			liveFor := func(branch *rctypes.LeaderState) Leader {
				t.Helper()
				live, err := newEpochLeader(&fakePolicies{policy: policy}, branch.Epoch, branch.Start, nodes, nil, func() (Leader, error) {
					return leader.NewEpochReputation(branch.Genesis, branch.Epoch, branch.Start, root.Quorum, nodes, func() (leader.LeaderHead, error) {
						return leader.LeaderHead{Round: headRound, State: branch}, nil
					})
				})
				require.NoError(t, err)
				return live
			}
			// Make the sibling distinguishable at the exact selection cutoff:
			// exclude the full-committee leader while retaining quorum weight.
			full, err := liveFor(ring).GetLeaderForRound(headRound + 1)
			require.NoError(t, err)
			sibling := ring.Clone()
			voters := slices.DeleteFunc(slices.Clone(names), func(n string) bool { return n == full.String() })
			cutoff := headRound + 1 - ring.Lag
			for i, record := range sibling.Records {
				if policy == trustbase.LeaderPolicyReputationV2 || record.Round == cutoff {
					sibling.Records[i].Voters, err = rctypes.LeaderBitmap(names, voters)
					require.NoError(t, err)
				}
			}
			other, err := liveFor(sibling).GetLeaderForRound(headRound + 1)
			require.NoError(t, err)
			require.NotEqual(t, full, other)
			for _, branch := range []*rctypes.LeaderState{ring, sibling, ring} {
				live := liveFor(branch)
				for _, round := range []uint64{headRound, headRound + 1, branch.Start + branch.Lag + 252} {
					want, err := live.GetLeaderForRound(round)
					require.NoError(t, err)
					got, err := inputs.QualityLeader(root, branch, round)
					require.NoError(t, err)
					require.Equal(t, want.String(), got)
				}
			}
			// The same branch after serializing the retained ring and rebuilding
			// the cache selects the same collector, including the recovery run.
			raw, err := types.Cbor.Marshal(sibling)
			require.NoError(t, err)
			var restored rctypes.LeaderState
			require.NoError(t, types.Cbor.Unmarshal(raw, &restored))
			cold := trustLeaderInputs{quality: &qualityScheduleCache{}}
			for _, round := range []uint64{headRound + 1, ring.Start + ring.Lag + 252} {
				want, err := liveFor(sibling).GetLeaderForRound(round)
				require.NoError(t, err)
				got, err := cold.QualityLeader(root, &restored, round)
				require.NoError(t, err)
				require.Equal(t, want.String(), got)
			}
			bad := ring.Clone()
			bad.Genesis[0] = 2
			invalid := root
			invalid.Members = nil
			_, err = inputs.QualityLeader(invalid, bad, headRound+1)
			require.Error(t, err)
			_, err = inputs.QualityLeader(root, ring, headRound+1)
			require.NoError(t, err)
		})
	}
}
