package leader

import (
	"math"
	"slices"
	"testing"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
)

func TestRootSubstituteVectors(t *testing.T) {
	require.Equal(t, uint64(0x209d653ce1e9c545), substitute(1, 1))
	require.Equal(t, uint64(0xeb2d4e2aa6cd786b), substitute(3, 1000))
	require.Equal(t, uint64(0x96e10fcc6f7af87d), substitute(1<<40, 1<<63|5))
}

func TestLeaderForParent(t *testing.T) {
	head := &LeaderHead{}
	e := erSelector(t, erNodes(t, 1, 1, 1, 1), 1, 3, head)
	const r = 100
	pick := func(s *rctypes.LeaderState, r uint64) peer.ID {
		t.Helper()
		id, err := e.LeaderForParent(s, r)
		require.NoError(t, err)
		return id
	}
	owner := pick(nil, r)
	i := slices.Index(e.members, owner)
	mask := byte(15 &^ (1 << i))
	state, err := rctypes.NewLeaderState(erGenesis, 2, 1, 4, 1)
	require.NoError(t, err)
	for round := uint64(r - 8 - 31); round < r; round++ {
		votes := mask
		if round > r-8 {
			votes = 15
		}
		state, err = state.Next(round, []byte{votes}, round%4+1)
		require.NoError(t, err)
	}
	require.Len(t, state.Records, 39)
	// Exactly 32 consecutive omissions at the cutoff. The seven newer votes
	// must not change this choice, even when a node already knows them.
	replacement := pick(state, r)
	require.NotEqual(t, owner, replacement)
	eligible := slices.Delete(slices.Clone(e.members), i, i+1)
	require.Equal(t, eligible[substitute(2, r)%3], replacement)
	head.State = state
	historical, err := e.LeaderAtCut(r-8, r)
	require.NoError(t, err)
	require.Equal(t, owner, historical)
	historical, err = e.LeaderAtCut(r-7, r)
	require.NoError(t, err)
	require.Equal(t, replacement, historical)
	_, err = e.LeaderAtCut(r-7, r-1)
	require.ErrorIs(t, err, rctypes.ErrHistoryRefused)
	for _, idx := range []int{0, 31} {
		live := state.Clone()
		live.Records[idx].Voters[0] = 15
		require.Equal(t, owner, pick(live, r))
	}
	short := state.Clone()
	short.Records = short.Records[1:]
	require.Equal(t, owner, pick(short, r))
	wrong := state.Clone()
	wrong.Epoch++
	require.Equal(t, owner, pick(wrong, r))
	weak := state.Clone()
	for j := range weak.Records {
		if weak.Records[j].Collector != 0 {
			weak.Records[j].Collector = 1
		}
	}
	require.Equal(t, owner, pick(weak, r), "one witness at F")
	weak.Records[31].Collector = 2
	require.Equal(t, replacement, pick(weak, r))
	stale := state.Clone()
	stale.Records = stale.Records[:32]
	require.Equal(t, owner, pick(stale, r), "commit is one round too old")
	stale.Records = state.Records[:33]
	require.Equal(t, replacement, pick(stale, r), "prospective block commits P at the cutoff")
	require.Equal(t, replacement, pick(state, r), "same round, different parent")
	// P follows a gap. Only certifying X proves that P committed.
	stale.Records = state.Records[:32]
	p, err := stale.Next(r-2, []byte{15}, 1)
	require.NoError(t, err)
	require.Equal(t, owner, pick(p, r))
	predicted, err := e.PredictCollector(p, r)
	require.NoError(t, err)
	x, err := p.Next(r-1, []byte{15}, 1)
	require.NoError(t, err)
	require.Equal(t, replacement, predicted)
	require.Equal(t, pick(x, r), predicted)
	for off := uint64(0); off < 4; off++ {
		run := e.start + e.lag + RecoverySpacing - RecoveryRun + uint64(i)*RecoverySpacing + off
		h := state.Clone()
		for j := range h.Records {
			h.Records[j].Round += run - r
		}
		require.Equal(t, owner, pick(h, run))
	}
	_, err = e.LeaderForParent(state, 0)
	require.ErrorIs(t, err, ErrBeforeStart)
	require.NotEmpty(t, pick(state, math.MaxUint64))
}

// A single heavy witness can exceed F. Two lights cannot. The original
// period has a common divisor of two and includes multiple heavy slots.
func TestWeightedReassignment(t *testing.T) {
	nodes := committee(t, 10, 4, 2, 2, 2)
	e := erSelector(t, nodes, 1, 14, nil)
	slots := slices.DeleteFunc(referenceSchedule(nodes, 10), func(i int) bool { return i == 4 })
	require.Len(t, slots, 9)
	state := erRing(t, 5, 1)
	for r := uint64(2); r < 200; r++ {
		owner, err := e.LeaderForParent(nil, r)
		require.NoError(t, err)
		if r >= 41 && owner == e.members[4] {
			got, err := e.LeaderForParent(state, r)
			require.NoError(t, err)
			require.Equal(t, e.members[slots[substitute(2, r)%9]], got)
			light := state.Clone()
			for i := range light.Records {
				if light.Records[i].Collector != 0 {
					light.Records[i].Collector = uint64(i%2 + 3)
				}
			}
			got, err = e.LeaderForParent(light, r)
			require.NoError(t, err)
			require.Equal(t, owner, got)
		}
		state, err = state.Next(r, []byte{15}, 1)
		require.NoError(t, err)
	}
}
