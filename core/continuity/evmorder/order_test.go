package evmorder

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"slices"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-go-base/types"
)

func seatsOf(t *testing.T, ids []string) []Seat {
	t.Helper()
	seats := make([]Seat, len(ids))
	for i, v := range ids {
		b, err := hex.DecodeString(v)
		require.NoError(t, err)
		require.Len(t, b, 8)
		seats[i] = Seat{ID: binary.BigEndian.Uint64(b), NodeID: fmt.Sprintf("peer-%d", i)}
	}
	return seats
}

func TestSharedOrderVectors(t *testing.T) {
	type vector struct {
		Partition                                types.PartitionID
		Shard, Epoch, Start, Round, Leader, Case string
		Seats, IDs, Leaders                      []string
	}
	var vectors struct{ Cases, Transitions []vector }
	raw, err := os.ReadFile("testdata/vectors.json")
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(raw, &vectors))
	require.Len(t, vectors.Cases, 16)
	for _, v := range append(vectors.Cases, vectors.Transitions...) {
		t.Run(fmt.Sprintf("%s-%d", v.Case, len(v.Seats)), func(t *testing.T) {
			var shard types.ShardID
			require.NoError(t, shard.UnmarshalText([]byte("0x"+v.Shard)))
			e, err := strconv.ParseUint(v.Epoch, 10, 64)
			require.NoError(t, err)
			start, err := strconv.ParseUint(v.Start, 10, 64)
			require.NoError(t, err)
			ids := v.Seats
			if ids == nil {
				ids = v.IDs
			}
			seats := seatsOf(t, ids)
			order, err := New(v.Partition, shard, e, seats)
			require.NoError(t, err)
			for i, expected := range v.Leaders {
				leader, err := order.AtRound(start, start+uint64(i))
				require.NoError(t, err)
				require.Equal(t, expected, fmt.Sprintf("%016x", leader.ID))
			}
			if v.Leader != "" {
				round, err := strconv.ParseUint(v.Round, 10, 64)
				require.NoError(t, err)
				leader, err := order.AtRound(start, round)
				require.NoError(t, err)
				require.Equal(t, v.Leader, fmt.Sprintf("%016x", leader.ID))
				// Rebasing the peer keys changes only the returned address, never the ID order.
				for i := range seats {
					seats[i].NodeID += "-new-key"
				}
				changed, err := New(v.Partition, shard, e, seats)
				require.NoError(t, err)
				other, err := changed.AtRound(start, round)
				require.NoError(t, err)
				require.Equal(t, leader.ID, other.ID)
				require.NotEqual(t, leader.NodeID, other.NodeID)
			}
		})
	}
}

func TestPassedOverVectors(t *testing.T) {
	var vectors struct {
		PassedOver []struct {
			Partition               types.PartitionID
			Shard, Epoch, Start     string
			Seats, Without, Leaders []string
		}
	}
	raw, err := os.ReadFile("testdata/vectors.json")
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(raw, &vectors))
	require.NotEmpty(t, vectors.PassedOver)
	for _, v := range vectors.PassedOver {
		var shard types.ShardID
		require.NoError(t, shard.UnmarshalText([]byte("0x"+v.Shard)))
		epoch, err := strconv.ParseUint(v.Epoch, 10, 64)
		require.NoError(t, err)
		start, err := strconv.ParseUint(v.Start, 10, 64)
		require.NoError(t, err)
		order, err := New(v.Partition, shard, epoch, seatsOf(t, v.Seats))
		require.NoError(t, err)
		without := func(id uint64) bool { return slices.Contains(v.Without, fmt.Sprintf("%016x", id)) }
		for i, want := range v.Leaders {
			seat, err := order.AtRoundWithout(start, start+uint64(i), without)
			require.NoError(t, err)
			require.Equal(t, want, fmt.Sprintf("%016x", seat.ID))
			own, err := order.AtRound(start, start+uint64(i))
			require.NoError(t, err)
			if !without(own.ID) {
				require.Equal(t, own, seat, "a healthy seat keeps its turn")
			}
			require.Equal(t, own, order.LeaderWithout(uint64(i), func(uint64) bool { return true }))
		}
		_, err = order.AtRoundWithout(start, start-1, without)
		require.ErrorIs(t, err, ErrOrder)
	}
}

func fixtureOrder(t *testing.T, n int, epoch uint64) *Order {
	t.Helper()
	seats := make([]Seat, n)
	for i := range seats {
		seats[i].ID = uint64(i + 1)
		seats[i].NodeID = fmt.Sprint(i + 1)
	}
	o, err := New(8, types.ShardID{}, epoch, seats)
	require.NoError(t, err)
	return o
}

func TestCycleOrderAndSpacing(t *testing.T) {
	for n := 1; n <= 16; n++ {
		o := fixtureOrder(t, n, 11)
		last := map[uint64]uint64{}
		var previous uint64
		for c := uint64(0); c < 64; c++ {
			seen := map[uint64]bool{}
			for i := uint64(0); i < uint64(n); i++ {
				slot := c*uint64(n) + i
				id := o.Leader(slot).ID
				require.False(t, seen[id], "one turn per seat in the cycle")
				if n > 1 && slot > 0 {
					require.NotEqual(t, previous, id, "no repeated boundary seat")
				}
				if earlier, ok := last[id]; ok {
					require.LessOrEqual(t, slot-earlier, uint64(2*n-1))
				}
				seen[id], last[id], previous = true, slot, id
			}
		}
		// A large slot must take bounded work even for the two-seat case.
		require.NotZero(t, o.Leader(math.MaxUint64).ID)
	}
}

func TestAcrossAssignmentSpacing(t *testing.T) {
	for oldN := 1; oldN <= 16; oldN++ {
		old := fixtureOrder(t, oldN, 11)
		for newN := 1; newN <= 16; newN++ {
			next := fixtureOrder(t, newN, 12)
			for cut := uint64(oldN); cut <= uint64(3*oldN); cut++ {
				previous := map[uint64]uint64{}
				for slot := uint64(0); slot < cut; slot++ {
					previous[old.Leader(slot).ID] = slot
				}
				for slot := uint64(0); slot < uint64(newN); slot++ {
					if earlier, ok := previous[next.Leader(slot).ID]; ok {
						require.LessOrEqual(t, cut+slot-earlier, uint64(2*oldN+newN-2))
					}
				}
			}
		}
	}
}

func TestInvalidOrder(t *testing.T) {
	_, err := New(8, types.ShardID{}, 1, nil)
	require.ErrorIs(t, err, ErrOrder)
	o := fixtureOrder(t, 2, 1)
	_, err = New(8, types.ShardID{}, 1, []Seat{o.seats[0], o.seats[0]})
	require.ErrorIs(t, err, ErrOrder)
	_, err = o.AtRound(9, 8)
	require.ErrorIs(t, err, ErrOrder)
	_, err = o.AtRound(0, 8)
	require.ErrorIs(t, err, ErrOrder)
}

func TestAssignmentStartCommitment(t *testing.T) {
	a := Start{Partition: 8, Epoch: 1, Round: 73}
	b := Start{Partition: 9, Epoch: 4, Round: 99}
	d, err := Commitment([]Start{a, b})
	require.NoError(t, err)
	e, err := Commitment([]Start{b, a})
	require.NoError(t, err)
	require.Equal(t, d, e)
	a.Round++
	e, err = Commitment([]Start{a, b})
	require.NoError(t, err)
	require.NotEqual(t, d, e)
	_, err = Commitment([]Start{a, a})
	require.ErrorIs(t, err, ErrOrder)
	e, err = Commitment(nil)
	require.NoError(t, err)
	require.Nil(t, e)
}
