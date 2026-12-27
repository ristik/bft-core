package leader

import (
	"bytes"
	"math"
	"slices"

	"github.com/libp2p/go-libp2p/core/peer"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
)

// Previous is the closed epoch's voting history as one root sees it from the
// next epoch. It serves only that root's early timeout. The leader schedule
// never reads it.
type Previous struct {
	start    uint64 // the new epoch's first round
	last     uint64 // the last round this root played in the closed epoch
	history  rctypes.LeaderHistory
	members  []peer.ID // the closed committee, for the collectors in history
	position []int     // a new member's place in the closed committee, or -1
}

// Previous takes over the closing history of the epoch before e. It returns
// nil if that history isn't old's own, or if self wasn't a member of the closed
// committee: a follower gets no votes, so it can't tell who was silent. A
// member under another signing key counts as a new one.
func (e *EpochReputation) Previous(old *EpochReputation, closing *rctypes.LeaderState, last uint64, self peer.ID) *Previous {
	if old == nil || !slices.Contains(old.members, self) || old.epoch+1 != e.epoch || closing == nil || closing.Epoch != old.epoch || closing.Start != old.start ||
		closing.Members != uint64(len(old.members)) || !bytes.Equal(closing.Genesis, old.genesis) || closing.Valid() != nil {
		return nil
	}
	p := &Previous{start: e.start, last: last, members: old.members, position: make([]int, len(e.nodes))}
	for i, id := range e.members {
		p.position[i] = slices.Index(old.members, id)
		if j := p.position[i]; j >= 0 && !bytes.Equal(e.nodes[i].SigKey, old.nodes[j].SigKey) {
			p.position[i] = -1
		}
	}
	for _, x := range closing.Records {
		x.Round = p.Round(x.Round)
		p.history = append(p.history, x)
	}
	return p
}

// Round moves a round of the closed epoch so that the last one played comes
// directly before the new epoch. The new epoch can start several rounds
// later. Nobody could be heard in the rounds between, so they aren't silence.
func (p *Previous) Round(round uint64) uint64 {
	age := p.last - min(round, p.last)
	if age >= p.start-1 {
		return 1
	}
	return p.start - 1 - age
}

// Signed takes over the rounds signed by the members who stay with their key.
// Everybody else counts as heard on entry and gets a full window.
func (e *EpochReputation) Signed(p *Previous, signed map[string]uint64, entry uint64) map[string]uint64 {
	next := make(map[string]uint64, len(e.nodes))
	for i, n := range e.nodes {
		if p.position[i] < 0 {
			next[n.NodeID] = entry
		} else if round, ok := signed[n.NodeID]; ok {
			next[n.NodeID] = p.Round(round)
		}
	}
	return next
}

// ShouldTimeout is a local decision only. Both roles use the certified
// parent, but a predicted commit cannot supply evidence of absence. With
// previous, the certificates of the closed epoch count after this epoch's
// own, and the start of the epoch counts as a commit.
func (e *EpochReputation) ShouldTimeout(parent *rctypes.LeaderState, round uint64, self peer.ID, since uint64, signed map[string]uint64, previous *Previous) bool {
	n := len(e.members)
	window := 2 * uint64(n)
	if since == 0 || round <= since || round-since <= window || round == math.MaxUint64 {
		return false
	}
	var h rctypes.LeaderHistory
	var commit, last uint64
	if previous != nil {
		commit, last = e.start-1, e.start-1
	}
	// Before the epoch's first certificate there is no parent.
	if previous == nil || parent != nil {
		if parent == nil || parent.Epoch != e.epoch || parent.Start != e.start || parent.Members != uint64(n) ||
			!bytes.Equal(parent.Genesis, e.genesis) || parent.Valid() != nil {
			return false
		}
		h = parent.History(e.epoch)
		last = h[len(h)-1].Round
		c, ok := h.LastCommit()
		if !ok && previous == nil {
			return false
		}
		commit = max(commit, c)
	}
	if last >= round || round-commit > e.lag {
		return false
	}
	// Recovery slots can displace our collection turn for longer than
	// the local window. Without a timeout (broadcast) or our own collection
	// (unicast), we had no reason to hear even a perfectly live late voter.
	if round-last <= 1 && !collected(h, e.members, self, round, window) &&
		(previous == nil || !collected(previous.history, previous.members, self, round, window)) {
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
		heard := signed[e.nodes[i].NodeID]
		// A late member spoke last by the schedule of the closed epoch. If the
		// committee shrinks, its silence is still judged by the longer window.
		limit := window
		if previous != nil && previous.position[i] >= 0 && heard < e.start {
			limit = max(limit, 2*uint64(len(previous.members)))
		}
		if heard >= round || round-heard <= limit {
			continue
		}
		need, voted := omitted(h, commit, i, max(8, n))
		if need > 0 && !voted && previous != nil && previous.position[i] >= 0 {
			need, _ = omitted(previous.history, commit, previous.position[i], need)
		}
		if need == 0 {
			return true
		}
	}
	return false
}

// collected reports whether self had a reason to hear late voters within the
// window: a round timed out, or self collected the votes. A carrier in c
// identifies the collector of votes signed in c-1.
func collected(h rctypes.LeaderHistory, members []peer.ID, self peer.ID, round, window uint64) bool {
	for j := len(h) - 1; j >= 0 && round-h[j].Round < window; j-- {
		if c := h[j].Collector; h[j].Voters != nil && (c == 0 || members[c-1] == self) {
			return true
		}
	}
	return false
}

// omitted goes back from the last commit through the certificates without
// member i. It returns how many of need are still missing, and whether it
// stopped at a certificate with the member's vote.
func omitted(h rctypes.LeaderHistory, commit uint64, i, need int) (int, bool) {
	for j := len(h) - 1; j >= 0 && need > 0; j-- {
		x := h[j]
		if x.Round > commit || x.Voters == nil {
			continue
		}
		if x.Voters[i/8]&(1<<(i%8)) != 0 {
			return need, true
		}
		need--
	}
	return need, false
}
