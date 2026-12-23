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
	e := erSelector(t, erNodes(t, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1), 1, 11, nil)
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
		parent = x
		certified++
	}
	t.Logf("first pass %d, passed %d, missed proposal %d, missed collection %d, certified %d", firstPass, passed, lostProposal, lostCollector, certified)
	require.Positive(t, lostCollector)
	require.Positive(t, lostProposal)
	require.Positive(t, passed)
	require.Greater(t, certified, 7600)
}
