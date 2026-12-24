package leader

import (
	"math/rand/v2"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-go-base/types"
)

// #1743. Honest collectors include all timely outside votes. The group can
// withhold its votes, and on its own turns omit a fixed outside voter too.
// Exercise every sampled quorum at the first cutoff where it could matter.
func TestGroupTurns(t *testing.T) {
	epochs, rounds := 1, 512
	if os.Getenv("BFT_LEADER_SIM") == "1" {
		epochs, rounds = 24, 8192
	}
	for _, tc := range []struct{ seats, weight int }{{2, 100}, {3, 200}, {4, 250}, {5, 330}} {
		ordinary, groupTurns, surrendered := 0, 0, 0
		for epoch := 1; epoch <= epochs; epoch++ {
			rng := rand.New(rand.NewPCG(1743, uint64(epoch)))
			nodes := erNodes(t, make([]uint64, 16)...)
			slices.SortFunc(nodes, func(a, b *types.NodeInfo) int { return strings.Compare(a.NodeID, b.NodeID) })
			order := rng.Perm(16)
			group := uint(0)
			for i, j := range order {
				w, n, k := 1000-tc.weight, 16-tc.seats, i-tc.seats
				if i < tc.seats {
					group |= 1 << j
					w, n, k = tc.weight, tc.seats, i
				}
				nodes[j].Stake = uint64(w / n)
				if k < w%n {
					nodes[j].Stake++
				}
			}
			e, err := NewEpochReputation(erGenesis, uint64(epoch), 1, 667, nodes, func() (LeaderHead, error) { panic("local lookup") })
			require.NoError(t, err)
			var sets [2][][]byte
			for class := range sets {
				base := uint(0xffff)
				if class == 1 {
					base &^= 1 << order[tc.seats]
				}
				sets[class] = append(sets[class], bitmapOf(base, 16))
				for len(sets[class]) < 33 {
					mask := base &^ (group & rng.Uint())
					weight := uint64(0)
					for i, n := range nodes {
						if mask&(1<<i) != 0 {
							weight += n.Stake
						}
					}
					if weight >= 667 {
						sets[class] = append(sets[class], bitmapOf(mask, 16))
					}
				}
			}
			state, err := rctypes.NewLeaderState(erGenesis, e.epoch, 1, 16, 1)
			require.NoError(t, err)
			for r := uint64(2); r < 73+uint64(rounds); r++ {
				owner, err := e.LeaderForParent(nil, r)
				if err != nil {
					t.Fatal(err)
				}
				rank := slices.Index(e.members, owner)
				if r >= 73 {
					rec := &state.Records[len(state.Records)-8]
					if rec.Round != r-8 {
						t.Fatal("wrong cutoff")
					}
					class := int(group >> (rec.Collector - 1) & 1)
					var best []byte
					var chosen int
					won := false
					for _, votes := range sets[class] {
						rec.Voters = votes
						got, err := e.LeaderForParent(state, r)
						if err != nil {
							t.Fatal(err)
						}
						win := group&(1<<slices.Index(e.members, got)) != 0
						if got != owner && group&(1<<rank) == 0 {
							t.Fatalf("epoch %d round %d: changed outside owner", epoch, r)
						}
						if !win && group&(1<<rank) != 0 {
							surrendered++
						}
						if best == nil || win && !won || win == won && rng.IntN(2) == 0 {
							best, won, chosen = votes, win, slices.Index(e.members, got)
						}
					}
					rec.Voters = best
					rank = chosen
					if _, recovery := e.recoveryMember(r); !recovery {
						ordinary++
						if won {
							groupTurns++
						}
						if won != (group&(1<<slices.Index(e.members, owner)) != 0) {
							t.Fatalf("epoch %d round %d changed group share", epoch, r)
						}
					}
				}
				class := int(group >> rank & 1)
				state, err = state.Next(r, sets[class][0], uint64(rank+1))
				if err != nil {
					t.Fatal(err)
				}
			}
		}
		t.Logf("%d/16, %d%% stake, %d/%d ordinary turns (%.3f%%), no extra turns, %d losing alternatives", tc.seats, tc.weight/10, groupTurns, ordinary, 100*float64(groupTurns)/float64(ordinary), surrendered)
	}
}

// Both the proposer and the following collector must be online to
// certify X. Only certified blocks advance the simulated parent.
func TestFiveOfSixteenOffline(t *testing.T) {
	t.Run("equal", func(t *testing.T) { fiveOffline(t, []uint64{1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1}) })
	t.Run("unequal", func(t *testing.T) { fiveOffline(t, []uint64{1, 4, 2, 3, 1, 3, 2, 1, 3, 1, 2, 1, 3, 1, 2, 3}) })
}

func outageSelector(t *testing.T, weights []uint64) *EpochReputation {
	nodes := erNodes(t, weights...)
	slices.SortFunc(nodes, func(a, b *types.NodeInfo) int { return strings.Compare(a.NodeID, b.NodeID) })
	var live, total uint64
	for i, w := range weights {
		nodes[i].Stake = w
		total += w
		if i < 11 {
			live += w
		}
	}
	quorum := 2*total/3 + 1
	require.GreaterOrEqual(t, live, quorum)
	return erSelector(t, nodes, 1, quorum, nil)
}

func fiveOffline(t *testing.T, weights []uint64) {
	e := outageSelector(t, weights)
	var lastCommit, longest uint64
	var parent *rctypes.LeaderState
	var lostProposal, lostCollector, certified, passed int
	var firstPass uint64
	for r := uint64(1); r <= 8192; r++ {
		id, err := e.LeaderForParent(parent, r)
		require.NoError(t, err)
		rank := slices.Index(e.members, id)
		if rank >= 11 {
			lostProposal++
			if r > 512 {
				_, run := e.recoveryMember(r)
				require.True(t, run, r)
			}
			continue
		}
		if e.orderedLeader(r) != id {
			if _, run := e.recoveryMember(r); !run {
				passed++
				if firstPass == 0 {
					firstPass = r
				}
			}
		}
		var x *rctypes.LeaderState
		if parent == nil {
			x, err = rctypes.NewLeaderState(erGenesis, e.epoch, 1, 16, r)
		} else {
			x, err = parent.Next(r, []byte{0xff, 7}, uint64(rank+1))
		}
		require.NoError(t, err)
		collector, err := e.LeaderForParent(x, r+1)
		require.NoError(t, err)
		predicted, err := e.PredictCollector(parent, r+1)
		require.NoError(t, err)
		require.Equal(t, collector, predicted, r)
		if slices.Index(e.members, collector) >= 11 {
			lostCollector++
			if r > 512 {
				_, run := e.recoveryMember(r + 1)
				require.True(t, run, r)
			}
			continue
		}
		if parent != nil && parent.Records[len(parent.Records)-1].Round == r-1 {
			longest = max(longest, r-lastCommit)
			lastCommit = r
		}
		parent = x
		certified++
	}
	t.Logf("first pass %d, passed %d, missed proposal %d, missed collection %d, certified %d", firstPass, passed, lostProposal, lostCollector, certified)
	longest = max(longest, 8192-lastCommit)
	t.Logf("longest commit interval %d rounds", longest)
	require.Less(t, longest, uint64(64))
	require.Positive(t, lostCollector)
	require.Positive(t, lostProposal)
	require.Positive(t, passed)
	require.Greater(t, certified, 7600)
}

// Compare certified parents on the same chain. A stale lookup is a
// counterfactual, never an extra miss charged to the current branch.
func TestDifferentParentChoices(t *testing.T) {
	e := outageSelector(t, []uint64{1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1})
	rng := rand.New(rand.NewPCG(1797, 1743))
	var parent *rctypes.LeaderState
	var recent [9]*rctypes.LeaderState
	var pairs, different [9]int
	var turns [11][]bool
	var worst [2]int
	var tip uint64
	var missedLive, certified int
	const rounds = 10000
	for r := uint64(1); r <= rounds; r++ {
		id, err := e.LeaderForParent(parent, r)
		require.NoError(t, err)
		for age := uint64(2); age <= 8 && age < r; age++ {
			older := recent[(r-age)%9]
			if older == nil || older == parent {
				continue
			}
			other, err := e.LeaderForParent(older, r)
			require.NoError(t, err)
			pairs[age]++
			if id != other {
				different[age]++
			}
		}
		recent[r%9] = nil
		rank := slices.Index(e.members, id)
		if rank >= 11 || rng.IntN(100) < 5 {
			continue
		}
		var x *rctypes.LeaderState
		if parent == nil {
			x, err = rctypes.NewLeaderState(erGenesis, e.epoch, 1, 16, r)
		} else {
			x, err = parent.Next(r, []byte{0xff, 7}, uint64(rank+1))
		}
		require.NoError(t, err)
		collector, err := e.LeaderForParent(x, r+1)
		require.NoError(t, err)
		if slices.Index(e.members, collector) >= 11 {
			continue
		}
		// Record only the last miss of a scored gap, using this same parent.
		if tip != 0 && r > tip+1 && r-tip-1 <= 4*16+4 {
			missed, err := e.LeaderForParent(parent, r-1)
			require.NoError(t, err)
			if i := slices.Index(e.members, missed); i < 11 {
				missedLive++
				turns[i] = append(turns[i], false)
				for k, size := range []int{8, 64} {
					misses := 0
					for _, ok := range turns[i][max(0, len(turns[i])-size):] {
						if !ok {
							misses++
						}
					}
					worst[k] = max(worst[k], misses)
				}
			}
		}
		turns[rank] = append(turns[rank], true)
		certified++
		parent, tip, recent[r%9] = x, r, x
	}
	t.Logf("ages 2..8: differences %v / %v pairs, %d certified, %d charged live misses, max in 8/64 turns %v", different[2:], pairs[2:], certified, missedLive, worst)
	require.Positive(t, different[7])
	require.Greater(t, different[8], different[7])
}
