package consensus

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"log/slog"
	"maps"
	"slices"

	"github.com/unicitynetwork/bft-go-base/types"

	"github.com/unicitynetwork/bft-core/core/logger"
	"github.com/unicitynetwork/bft-core/core/network"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
)

// A leader proposes all requests that wait. If the chain it extends lacks three or more rounds in a row among the last sizeWindow, it
// proposes at most network.OrdinaryProposalSize of them, a half of that after six and a quarter after nine. A request over that limit waits.
// One round in sizeWindow then proposes one of these alone.
//
// Three rounds, because one silent leader costs two: its own round, and the round before, whose votes go to it. So single silent leaders
// change nothing. The longest gap in the window becomes shorter as it moves out, so the limit grows back in the same steps.
//
// Which requests go first is drawn by lot (lot), for each round anew. An order by the time a shard waits would not do: the certificate of its
// timeout counts as one, so with more requests than fit some shards would always come after the others.
//
// The choice follows from the round, the certified chain and the requests the leader has, also after a restart. No root judges another one's
// proposal by it.
const sizeWindow = 32

// longestGap is how many rounds in a row before round, within sizeWindow, have no block in the chain that ends at the certified round parent.
// history is the chain's certified rounds up to parent, oldest first.
func longestGap(round, parent uint64, history drctypes.LeaderHistory) (gap uint64) {
	first := uint64(0) // the round before the window
	if round > sizeWindow {
		first = round - sizeWindow - 1
	}
	next := round
	for i := len(history); ; i-- {
		if last := max(parent, first); next > last+1 { // the history repeats parent
			gap = max(gap, next-last-1)
		}
		next = parent
		if i == 0 || next <= first {
			return gap
		}
		parent = history[i-1].Round
	}
}

// sizeLimit is how many bytes of requests a proposal may have after gap missing rounds in a row, false for no limit.
func sizeLimit(gap uint64) (bytes uint64, ok bool) {
	if gap < 3 {
		return 0, false
	}
	return network.OrdinaryProposalSize >> min(gap/3-1, 2), true
}

// largeRequestTurn reports whether round is the one of its window that proposes a large request, and the number of the window. The place in
// the window moves, so that it does not always meet the same leader: consecutive multiples of the golden ratio are spread evenly.
func largeRequestTurn(round uint64) (turn uint64, ok bool) {
	turn = round / sizeWindow
	const golden = 0x9E3779B97F4A7C15 // 2^64 divided by the golden ratio
	return turn, round%sizeWindow == turn*golden>>59
}

// requestChoice is IrReqBuffer.choose for the proposal of round on the block of parentQC, nil if no request waits.
func (x *ConsensusManager) requestChoice(round uint64, parentQC *drctypes.QuorumCert) func(map[types.PartitionShardID]*irChange) map[types.PartitionShardID]*irChange {
	var parent uint64
	var history drctypes.LeaderHistory
	switch {
	case parentQC != nil:
		parent = parentQC.GetRound()
		if b, err := x.blockStore().Block(parent); err == nil && b.ShardState.Leader != nil {
			history = b.ShardState.Leader.Records
		}
	case x.epochAnchor != nil:
		parent = x.epochAnchor.Slot
	}
	limit, ok := sizeLimit(longestGap(round, parent, history))
	if !ok {
		return nil
	}
	return func(requests map[types.PartitionShardID]*irChange) map[types.PartitionShardID]*irChange {
		return takeWaiting(round, limit, requests, x.log)
	}
}

// lot is the place of a shard in draw n: the lowest goes first.
func lot(n uint64, key types.PartitionShardID) [sha256.Size]byte {
	b := binary.BigEndian.AppendUint64(nil, n)
	b = binary.BigEndian.AppendUint32(b, uint32(key.PartitionID))
	return sha256.Sum256(append(b, key.ShardID...))
}

// takeWaiting removes the requests that wait from those for the proposal of round, with at most limit bytes, and returns them.
func takeWaiting(round, limit uint64, requests map[types.PartitionShardID]*irChange, log *slog.Logger) map[types.PartitionShardID]*irChange {
	type sized struct {
		bytes uint64
		lot   [sha256.Size]byte
	}
	turn, large := largeRequestTurn(round)
	sizes := make(map[types.PartitionShardID]sized, len(requests))
	for key, r := range requests {
		n, err := encodedSize(r.Req)
		if err != nil {
			continue // the proposal's own encoding reports it
		}
		draw := round
		if n > limit {
			draw = turn
		}
		sizes[key] = sized{n, lot(draw, key)}
	}
	order := slices.SortedFunc(maps.Keys(sizes), func(a, b types.PartitionShardID) int {
		if la, lb := sizes[a].bytes > limit, sizes[b].bytes > limit; la != lb { // the large ones first
			if la {
				return -1
			}
			return 1
		}
		la, lb := sizes[a].lot, sizes[b].lot
		return bytes.Compare(la[:], lb[:])
	})
	waiting := make(map[types.PartitionShardID]*irChange)
	var used uint64
	for _, key := range order {
		size := sizes[key].bytes
		if used+size <= limit || large && used == 0 && size > limit {
			used += size
			continue
		}
		req := requests[key].Req
		log.Debug("request waits, rounds were lost lately", logger.Shard(req.Partition, req.Shard), slog.Uint64("bytes", size))
		waiting[key] = requests[key]
		delete(requests, key)
	}
	return waiting
}
