// Package evmorder defines the fixed, per-seat EVM proposer order.
// The result depends only on the committed assignment and shard attempt slot.
package evmorder

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"

	"github.com/unicitynetwork/bft-go-base/types"
)

const (
	Domain   = "unicity/evm-order/v1"
	MaxSeats = 16
)

var ErrOrder = errors.New("invalid EVM leader order")

type Seat struct {
	ID     [32]byte
	NodeID string
}

// Order owns an immutable snapshot of the assignment. The key and weight do
// not enter the order; the current node ID is used only to address the chosen seat.
type Order struct {
	prefix []byte
	seats  []Seat
}

// Singleton is the degenerate one-seat order: no ranking or history is needed.
func Singleton(nodeID string) (*Order, error) {
	if nodeID == "" {
		return nil, ErrOrder
	}
	return &Order{seats: []Seat{{NodeID: nodeID}}}, nil
}

func New(partition types.PartitionID, shard types.ShardID, epoch uint64, seats []Seat) (*Order, error) {
	if partition == 0 || len(seats) < 1 || len(seats) > MaxSeats {
		return nil, ErrOrder
	}
	ids := make(map[[32]byte]bool, len(seats))
	nodes := make(map[string]bool, len(seats))
	for _, seat := range seats {
		if seat.ID == ([32]byte{}) || seat.NodeID == "" || ids[seat.ID] || nodes[seat.NodeID] {
			return nil, fmt.Errorf("%w: empty or duplicate seat", ErrOrder)
		}
		ids[seat.ID], nodes[seat.NodeID] = true, true
	}
	prefix := append([]byte(Domain), positionBytes(partition, shard, epoch)...)
	return &Order{prefix: prefix, seats: slices.Clone(seats)}, nil
}

// positionBytes encodes partition u32, length of the canonical shard bytes u32,
// the canonical shard bytes (including their bitstring terminator), and epoch u64.
func positionBytes(partition types.PartitionID, shard types.ShardID, epoch uint64) []byte {
	b := binary.BigEndian.AppendUint32(nil, uint32(partition))
	shardBytes := shard.Bytes()
	b = binary.BigEndian.AppendUint32(b, uint32(len(shardBytes)))
	b = append(b, shardBytes...)
	return binary.BigEndian.AppendUint64(b, epoch)
}

// ranked is the unadjusted cycle order: append cycle u64 and staking ID (32
// bytes) to the domain and position, then sort by SHA-256 and ID on a tie.
func (o *Order) ranked(cycle uint64) []Seat {
	type rank struct {
		seat Seat
		hash [32]byte
	}
	ranks := make([]rank, len(o.seats))
	prefix := binary.BigEndian.AppendUint64(bytes.Clone(o.prefix), cycle)
	for i, seat := range o.seats {
		ranks[i] = rank{seat: seat, hash: sha256.Sum256(append(bytes.Clone(prefix), seat.ID[:]...))}
	}
	slices.SortFunc(ranks, func(a, b rank) int {
		if c := bytes.Compare(a.hash[:], b.hash[:]); c != 0 {
			return c
		}
		return bytes.Compare(a.seat.ID[:], b.seat.ID[:])
	})
	result := make([]Seat, len(ranks))
	for i, r := range ranks {
		result[i] = r.seat
	}
	return result
}

// Leader returns the seat for a zero-based slot. At n>=3 the first-two swap
// cannot change the previous cycle's tail, so only two raw cycles are needed.
// With two seats the boundary rule forces the same alternating order as cycle
// zero forever; with one seat there is nothing to swap. No history walk is needed.
func (o *Order) Leader(slot uint64) Seat {
	n := uint64(len(o.seats))
	if n == 1 {
		return o.seats[0]
	}
	cycle, index := slot/n, slot%n
	if n == 2 {
		return o.ranked(0)[index]
	}
	ranked := o.ranked(cycle)
	if cycle > 0 && ranked[0].ID == o.ranked(cycle - 1)[n-1].ID {
		ranked[0], ranked[1] = ranked[1], ranked[0]
	}
	return ranked[index]
}

// AtRound checks the stored initial round and selects the corresponding slot.
func (o *Order) AtRound(start, round uint64) (Seat, error) {
	if o == nil || start == 0 || round < start {
		return Seat{}, ErrOrder
	}
	return o.Leader(round - start), nil
}
