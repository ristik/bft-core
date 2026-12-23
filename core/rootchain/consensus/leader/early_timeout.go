package leader

import (
	"bytes"
	"math"
	"slices"

	"github.com/libp2p/go-libp2p/core/peer"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
)

// ShouldTimeout is a local decision only. Both roles use the certified
// parent, but a predicted commit cannot supply evidence of absence.
func (e *EpochReputation) ShouldTimeout(parent *rctypes.LeaderState, round uint64, self peer.ID, since uint64, signed map[string]uint64) bool {
	n := len(e.members)
	window := 2 * uint64(n)
	if since == 0 || round <= since || round-since <= window || round == math.MaxUint64 ||
		parent == nil || parent.Epoch != e.epoch || parent.Start != e.start || parent.Members != uint64(n) ||
		!bytes.Equal(parent.Genesis, e.genesis) || parent.Valid() != nil {
		return false
	}
	h := parent.History(e.epoch)
	commit, ok := h.LastCommit()
	if !ok || h[len(h)-1].Round >= round || round-commit > e.lag {
		return false
	}
	// Recovery slots can displace our collection turn for longer than
	// the local window. Without a timeout (broadcast) or our own collection
	// (unicast), we had no reason to hear even a perfectly live late voter.
	// A carrier in c identifies the collector of votes signed in c-1.
	opportunity := round-h[len(h)-1].Round > 1
	for j := len(h) - 1; !opportunity && j >= 0 && round-h[j].Round < window; j-- {
		c := h[j].Collector
		opportunity = h[j].Voters != nil && (c == 0 || e.members[c-1] == self)
	}
	if !opportunity {
		return false
	}
	proposer, err := e.LeaderForParent(parent, round)
	if err != nil {
		return false
	}
	collector, err := e.PredictCollector(parent, round+1)
	if err != nil {
		return false
	}
	for _, id := range [...]peer.ID{proposer, collector} {
		if id == self {
			continue
		}
		i := slices.Index(e.members, id)
		last := signed[e.nodes[i].NodeID]
		if last >= round || round-last <= window {
			continue
		}
		need := max(8, n)
		for j := len(h) - 1; j >= 0; j-- {
			x := h[j]
			if x.Round > commit || x.Voters == nil {
				continue
			}
			if x.Voters[i/8]&(1<<(i%8)) != 0 {
				break
			}
			need--
			if need == 0 {
				return true
			}
		}
	}
	return false
}
