package leader

import (
	"os"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
)

// Every QC includes all live members. A failed round costs the deadline
// or one 150 ms flight for each timeout wave. Replay the same rounds on
// three clocks (A at 3 s, A+B at 3 s and A+B at 10 s). Count ancestors
// when committed. Successful rounds use the 150 ms outage trial medians.
func TestEarlyTimeoutOutage(t *testing.T) {
	if os.Getenv("BFT_LEADER_SIM") != "1" {
		t.Skip("20 minute outage comparison")
	}
	for _, tc := range []struct{ n, down, ms int }{{4, 1, 627}, {16, 1, 644}, {16, 5, 644}} {
		n := tc.n
		weights := make([]uint64, n)
		for i := range weights {
			weights[i] = 1
		}
		nodes := erNodes(t, weights...)
		for epoch := 1; epoch <= 16; epoch++ {
			e, err := NewEpochReputation(erGenesis, uint64(epoch), 1, uint64(2*n/3+1), nodes, func() (LeaderHead, error) { panic("local lookup") })
			require.NoError(t, err)
			mask := uint(1<<n) - 1
			for i := 0; i < tc.down; i++ {
				mask &^= 1 << ((epoch - 1 + i) % n)
			}
			live := bitmapOf(mask, uint64(n))
			var parent *rctypes.LeaderState
			var elapsed, blocks [3]int
			var last uint64
			var certified, early, full int
			for r := uint64(1); slices.Min(elapsed[:]) <= 1200000; r++ {
				p, err := e.LeaderForParent(parent, r)
				require.NoError(t, err)
				c, err := e.PredictCollector(parent, r+1)
				require.NoError(t, err)
				i, j := slices.Index(e.members, p), slices.Index(e.members, c)
				failed := mask&(1<<i) == 0 || mask&(1<<j) == 0
				cost := [3]int{tc.ms, tc.ms, tc.ms}
				if failed {
					// The only absent signers never sent a message.
					votes := 0
					for j, id := range e.members {
						if mask&(1<<j) != 0 && e.ShouldTimeout(parent, r, id, 1, nil, nil) {
							votes++
						}
					}
					switch {
					case votes >= int(e.quorum):
						cost = [3]int{3000, 150, 150}
						early++
					case votes > (n-1)/3: // a second flight for the echoes
						cost = [3]int{3000, 300, 300}
						early++
					default:
						cost = [3]int{3000, 3000, 10000}
						full++
					}
				}
				for k := range elapsed {
					elapsed[k] += cost[k]
					if elapsed[k] <= 1200000 && !failed && r == last+1 {
						blocks[k] = certified
					}
				}
				if failed {
					continue
				}
				if parent == nil {
					parent, err = rctypes.NewLeaderState(erGenesis, e.epoch, 1, uint64(n), r)
				} else {
					parent, err = parent.Next(r, live, uint64(i+1))
				}
				require.NoError(t, err)
				last = r
				certified++
			}
			t.Logf("n=%d down=%d epoch=%d blocks=%v early=%d full=%d", n, tc.down, epoch, blocks, early, full)
			require.GreaterOrEqual(t, blocks[1], blocks[0])
		}
	}
}

// A 300 ms one-way link misses a 450 ms quorum. Deliver the late vote
// only to its collector after the next round starts. The distant vote
// enters the QC only when that member both proposes and collects.
func TestEarlyTimeoutDistantMember(t *testing.T) {
	for _, n := range []int{4, 16} {
		weights := make([]uint64, n)
		for i := range weights {
			weights[i] = 1
		}
		// In epoch 3 a recovery run leaves member 1 without a
		// collection for 42 rounds at n=16, r=348.
		epochs := 1
		if os.Getenv("BFT_LEADER_SIM") == "1" {
			epochs = 16
		}
		for epoch := 3; epoch < epochs+3; epoch++ {
			e, err := NewEpochReputation(erGenesis, uint64(epoch), 1, uint64(2*n/3+1), erNodes(t, weights...), func() (LeaderHead, error) { panic("local lookup") })
			require.NoError(t, err)
			for rank, slow := range e.members {
				name := slow.String()
				signed := make([]map[string]uint64, n)
				for i := range signed {
					signed[i] = make(map[string]uint64)
				}
				var parent *rctypes.LeaderState
				lastCollector := -1
				var carried []byte
				for r := uint64(1); r <= 1500; r++ {
					for i, id := range e.members {
						if e.ShouldTimeout(parent, r, id, 1, signed[i], nil) {
							t.Fatalf("n=%d slow=%d epoch=%d r=%d voter=%d last=%d", n, rank, epoch, r, i, signed[i][name])
						}
					}
					if lastCollector >= 0 {
						signed[lastCollector][name] = r - 1
					}
					p, err := e.LeaderForParent(parent, r)
					require.NoError(t, err)
					if parent == nil {
						parent, err = rctypes.NewLeaderState(erGenesis, e.epoch, 1, uint64(n), r)
					} else {
						parent, err = parent.Next(r, carried, uint64(slices.Index(e.members, p)+1))
					}
					require.NoError(t, err)
					c, err := e.LeaderForParent(parent, r+1)
					require.NoError(t, err)
					lastCollector = slices.Index(e.members, c)
					carried = bitmapOf(1<<n-1, uint64(n))
					if p != slow || c != slow {
						carried[rank/8] &^= 1 << (rank % 8)
					}
				}
			}
		}
	}
}
