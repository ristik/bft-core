package leader

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"slices"

	"github.com/libp2p/go-libp2p/core/peer"
)

const orderDomain = "unicity/root-order/v1"

// rawOrder sorts table positions in the installed committee's cycle. NewWeighted
// bounds its size to 256, so every position fits in the final byte of the seed.
func rawOrder(epoch, cycle uint64, n int) []uint8 {
	var seed [len(orderDomain) + 8 + 8 + 1]byte
	copy(seed[:], orderDomain)
	binary.BigEndian.PutUint64(seed[len(orderDomain):], epoch)
	binary.BigEndian.PutUint64(seed[len(orderDomain)+8:], cycle)
	keys := make([][sha256.Size]byte, n)
	order := make([]uint8, n)
	for i := range order {
		order[i] = uint8(i)
		seed[len(seed)-1] = uint8(i)
		keys[i] = sha256.Sum256(seed[:])
	}
	slices.SortFunc(order, func(a, b uint8) int {
		if d := bytes.Compare(keys[a][:], keys[b][:]); d != 0 {
			return d
		}
		return int(a) - int(b)
	})
	return order
}

// position caches one cycle. The selector fixes the epoch and installed count.
// The border exchange leaves the last index intact for committees of at least
// three members, so a cold lookup only needs the two raw orders.
func (e *EpochReputation) position(cycle, j uint64) uint64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.order == nil || e.cycle != cycle {
		n := len(e.members)
		order := rawOrder(e.epoch, cycle, n)
		if cycle > 0 && n > 1 && order[0] == rawOrder(e.epoch, cycle-1, n)[n-1] {
			order[0], order[1] = order[1], order[0]
		}
		e.cycle, e.order = cycle, order
	}
	return uint64(e.order[j])
}

// orderedLeader runs only after the actual round has selected the table.
// Reduce the cycle base before adding the permuted index. The partial cycle
// containing MaxUint64 may otherwise wrap, even with a valid input round.
func (e *EpochReputation) orderedLeader(round uint64, t *Weighted) peer.ID {
	x, n, p := round-e.start, uint64(len(e.members)), uint64(len(t.table))
	cycle, j := x/n, x%n
	slot := ((x-j)%p + e.position(cycle, j)) % p
	return t.members[t.table[slot]]
}
