package leader

import (
	"crypto/sha256"
	"fmt"
	"math"
	"slices"
	"strings"
	"testing"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-go-base/types"

	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/weightcap"
)

func TestRootOrderConcurrentColdLookups(t *testing.T) {
	nodes := erNodes(t, 1, 1, 1, 1, 1)
	e, err := NewEpochReputation(erGenesis, 0, 100, 4, nodes, func() (LeaderHead, error) {
		return LeaderHead{}, rctypes.ErrHistoryUnavailable
	})
	require.NoError(t, err)
	ids := sortedIDs(t, nodes)
	for i, idx := range []int{0, 1, 4, 2, 3, 0, 3, 2, 4, 1, 2, 1, 4, 0, 3} {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			t.Parallel()
			for range 20 {
				got, err := e.GetLeaderForRound(100 + uint64(i))
				require.NoError(t, err)
				require.Equal(t, ids[idx], got)
			}
		})
	}
}

func TestRootOrderBorders(t *testing.T) {
	e := &EpochReputation{members: sortedIDs(t, erNodes(t, 1, 1, 1, 1, 1))}
	require.Equal(t, []uint8{1, 2, 4, 0, 3}, rawOrder(0, 2, 5))
	// Start at the corrected cycle with a cold cache.
	for _, tc := range []struct {
		cycle uint64
		want  []uint8
	}{
		{2, []uint8{2, 1, 4, 0, 3}},
		{0, []uint8{0, 1, 4, 2, 3}},
		{1, []uint8{0, 3, 2, 4, 1}},
		{2, []uint8{2, 1, 4, 0, 3}},
	} {
		for j, w := range tc.want {
			require.EqualValues(t, w, e.position(tc.cycle, uint64(j)))
		}
	}
}

// Both hashes below are from validator_quality_simulation.py at fa1c9977cebd02b7808c8e6211d339aa11da2205.
// Concatenate raw_order and cycle_order as bytes, in the loop order below.
func TestRootOrderAgainstModel(t *testing.T) {
	h := sha256.New()
	ids := make([]peer.ID, weightcap.MaxMembers)
	for n := 4; n <= weightcap.MaxMembers; n++ {
		e := &EpochReputation{epoch: math.MaxUint64 - 7, members: ids[:n]}
		for _, c := range []uint64{0, 1, 2, 17, math.MaxUint64 / uint64(n)} {
			h.Write(rawOrder(e.epoch, c, n))
			for j := range n {
				h.Write([]byte{byte(e.position(c, uint64(j)))})
			}
		}
	}
	require.Equal(t, "bba0d9bef2ead2f600776836090ddc4fc0cbbaf585f67d534fcf38d13adb5f62", fmt.Sprintf("%x", h.Sum(nil)))
}

// Check the full order with one-based identities in canonical ID order. Each non-skipped
// carrier is committed after its lookup. Include two recovery runs, then jump to the
// last two cycles' worth of rounds with a sample exactly at each cutoff.
func TestRootOrderLeadersAndRestoreAgainstModel(t *testing.T) {
	const start = uint64(103)
	for n := 4; n <= 16; n++ {
		for _, epoch := range []uint64{1, math.MaxUint64 - 7} {
			for _, weighted := range []bool{false, true} {
				nodes := erNodes(t, make([]uint64, n)...)
				slices.SortFunc(nodes, func(a, b *types.NodeInfo) int { return strings.Compare(a.NodeID, b.NodeID) })
				var total uint64
				for i, node := range nodes {
					node.Stake = 2
					if weighted && n >= 5 {
						node.Stake = uint64(4 + 2*(i%3))
					}
					total += node.Stake
				}
				slices.Reverse(nodes)
				head := LeaderHead{Round: start - 1}
				build := func() *EpochReputation {
					e, err := NewEpochReputation(erGenesis, epoch, start, 2*total/3+1, nodes, func() (LeaderHead, error) { return head, nil })
					require.NoError(t, err)
					return e
				}
				e := build()
				lookup := func(r uint64, restore bool) {
					got, err := e.GetLeaderForRound(r)
					require.NoError(t, err, "n=%d r=%d", n, r)
					i := slices.Index(e.members, got)
					require.GreaterOrEqual(t, i, 0)
					want := e.orderedLeader(r)
					if r >= start+e.lag {
						if m, ok := e.recoveryMember(r); ok {
							want = m
						}
					}
					require.Equal(t, want, got, "no member is absent for the whole window")
					if restore {
						wire, err := types.Cbor.Marshal(head.State)
						require.NoError(t, err)
						var restored rctypes.LeaderState
						require.NoError(t, types.Cbor.Unmarshal(wire, &restored))
						require.NoError(t, restored.Valid())
						head.State = &restored
						e = build()
						again, err := e.GetLeaderForRound(r)
						require.NoError(t, err)
						require.Equal(t, got, again)
					}
				}
				full := uint(1<<n) - 1
				commit := func(r uint64, voters uint) {
					var err error
					head.State, err = head.State.Next(r, bitmapOf(voters, uint64(n)), 1)
					require.NoError(t, err)
					head.Round = r
				}
				for x := uint64(0); x < e.lag+2*RecoverySpacing+2*uint64(n); x++ {
					r := start + x
					lookup(r, x == e.lag || x == e.lag+RecoverySpacing || x == e.lag+RecoverySpacing-1)
					if x == 0 {
						var err error
						head.State, err = rctypes.NewLeaderState(erGenesis, epoch, start, uint64(n), r)
						require.NoError(t, err)
						head.Round = r
						continue
					}
					if x%7 == 2 || x%7 == 3 {
						continue
					}
					voters := full
					if x%3 != 0 {
						voters &^= 1 << (x % uint64(n))
					}
					commit(r, voters)
				}
				for left := 2 * n; left > 0; left-- {
					r := uint64(math.MaxUint64) - uint64(left-1)
					commit(r-e.lag, full)
					lookup(r, left == 1)
				}
			}
		}
	}
}
