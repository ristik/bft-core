package leader

import (
	"slices"
	"testing"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-go-base/types"
)

func epochSelector(t *testing.T, epoch, start uint64, nodes []*types.NodeInfo) *EpochReputation {
	t.Helper()
	n := uint64(len(nodes))
	e, err := NewEpochReputation(erGenesis, epoch, start, n-(n-1)/3, nodes, func() (LeaderHead, error) { panic("local lookup") })
	require.NoError(t, err)
	return e
}

// closedRing is a closing history in which every member but the absent ones voted.
func closedRing(t *testing.T, e *EpochReputation, end uint64, absent ...int) *rctypes.LeaderState {
	t.Helper()
	n := uint64(len(e.members))
	mask := uint(1)<<n - 1
	author := uint64(1)
	for _, i := range absent {
		mask &^= 1 << i
		if i == 0 {
			author = 2
		}
	}
	s, err := rctypes.NewLeaderState(erGenesis, e.epoch, e.start, n, e.start)
	require.NoError(t, err)
	for r := e.start + 1; r <= end; r++ {
		s, err = s.Next(r, bitmapOf(mask, n), author)
		require.NoError(t, err)
	}
	return s
}

// A living member whose votes always miss the certificate and reach only the
// collector. The unplayed rounds before the new epoch, 7 or 26 here, must not
// look like silence.
func TestEarlyTimeoutDistantAcrossEpochs(t *testing.T) {
	changes := map[int]int{4: 40, 7: 40, 16: 5}
	for n, count := range changes {
		weights := make([]uint64, n)
		for i := range weights {
			weights[i] = 1
		}
		for epoch := 1; epoch <= count; epoch++ {
			nodes := erNodes(t, weights...)
			e := epochSelector(t, uint64(epoch), 1, nodes)
			rank := epoch % n
			slow := e.members[rank]
			name := slow.String()
			signed := make([]map[string]uint64, n)
			for i := range signed {
				signed[i] = make(map[string]uint64)
			}
			var parent *rctypes.LeaderState
			var carried []byte
			collector := -1
			play := func(e *EpochReputation, r uint64) {
				if collector >= 0 {
					signed[collector][name] = r - 1
				}
				p, err := e.LeaderForParent(parent, r)
				require.NoError(t, err)
				if parent == nil {
					parent, err = rctypes.NewLeaderState(erGenesis, e.epoch, e.start, uint64(n), r)
				} else {
					parent, err = parent.Next(r, carried, uint64(slices.Index(e.members, p)+1))
				}
				require.NoError(t, err)
				c, err := e.LeaderForParent(parent, r+1)
				require.NoError(t, err)
				collector = slices.Index(e.members, c)
				carried = bitmapOf(1<<n-1, uint64(n))
				if p != slow || c != slow {
					carried[rank/8] &^= 1 << (rank % 8)
				}
			}
			end := uint64(100 + epoch*7%97)
			for r := uint64(1); r <= end; r++ {
				play(e, r)
			}
			collector = -1 // the last late vote belongs to the closed epoch
			next := epochSelector(t, uint64(epoch)+1, end+8+uint64(epoch%2*19), nodes)
			previous := next.Previous(e, parent, end, e.members[0])
			require.NotNil(t, previous)
			for i := range signed {
				signed[i] = next.Signed(previous, signed[i], next.start)
			}
			parent = nil
			for r := next.start; r < next.start+uint64(4*n+40); r++ {
				for i, id := range next.members {
					if i != rank && next.ShouldTimeout(parent, r, id, previous.Round(1), signed[i], previous) {
						t.Fatalf("n=%d epoch=%d: root %d gives up round %d, %d after the start; heard %d", n, epoch, i, r, r-next.start, signed[i][name])
					}
				}
				play(next, r)
			}
		}
	}
}

func TestEarlyTimeoutCarriedEvidence(t *testing.T) {
	nodes := erNodes(t, 1, 1, 1, 1, 1)
	for i, n := range nodes {
		n.SigKey = []byte{byte(i)}
	}
	const end, start = 60, 68
	old := epochSelector(t, 2, 1, nodes[:4])
	// The fifth member joins, so places in the committee can move.
	e := epochSelector(t, 3, start, nodes)
	gone, voter := old.members[1], old.members[0]
	place := slices.Index(e.members, gone)
	other := func(p, c peer.ID) peer.ID {
		return e.members[slices.IndexFunc(e.members, func(id peer.ID) bool { return id != p && id != c })]
	}
	// turn finds the first round from r on in which the member proposes or
	// collects, without the absent one in the other role.
	turn := func(id peer.ID, r uint64) (uint64, peer.ID) {
		for ; ; r++ {
			p, err := e.LeaderForParent(nil, r)
			require.NoError(t, err)
			c, err := e.PredictCollector(nil, r+1)
			require.NoError(t, err)
			if (p == id || c == id) && (id == gone || p != gone && c != gone) {
				return r, other(p, c)
			}
		}
	}
	closing := closedRing(t, old, end, 1)
	silent := func(e *EpochReputation, old *EpochReputation, closing *rctypes.LeaderState, id peer.ID, signed map[string]uint64, from uint64) bool {
		previous := e.Previous(old, closing, end, voter)
		if previous == nil {
			return false
		}
		r, self := turn(id, from)
		return e.ShouldTimeout(nil, r, self, previous.Round(1), e.Signed(previous, signed, start), previous)
	}
	// The second round: the first one timed out, which everybody hears.
	require.True(t, silent(e, old, closing, gone, nil, start+1))
	require.False(t, silent(e, old, closing, old.members[2], nil, start+1), "voted to the end")
	r, self := turn(gone, start+1)
	previous := e.Previous(old, closing, end, voter)
	require.False(t, e.ShouldTimeout(nil, r, self, previous.Round(1), nil, nil), "nothing carried")
	require.False(t, e.ShouldTimeout(nil, r, self, start, nil, previous), "this root restarted")
	signed := e.Signed(previous, map[string]uint64{gone.String(): 1}, start)
	require.True(t, e.ShouldTimeout(nil, r, self, previous.Round(1), signed, previous))
	signed[gone.String()] = start
	require.False(t, e.ShouldTimeout(nil, r, self, previous.Round(1), signed, previous), "heard in the new epoch")
	require.True(t, silent(e, old, closing, gone, map[string]uint64{gone.String(): end - 12}, start+1))
	require.False(t, silent(e, old, closing, gone, map[string]uint64{gone.String(): end - 5}, start+1), "heard late in the old epoch")

	// A member's vote in the newest certificate of the new epoch clears it.
	own, err := rctypes.NewLeaderState(erGenesis, 3, start, 5, start)
	require.NoError(t, err)
	mask := uint(31 &^ (1 << place))
	own, err = own.Next(start+1, bitmapOf(mask, 5), 1)
	require.NoError(t, err)
	own, err = own.Next(start+2, bitmapOf(mask, 5), 1)
	require.NoError(t, err)
	r, self = turn(gone, start+4)
	require.True(t, e.ShouldTimeout(own, r, self, previous.Round(1), nil, previous))
	own.Records[2].Voters = bitmapOf(31, 5)
	require.False(t, e.ShouldTimeout(own, r, self, previous.Round(1), nil, previous))
	// The start counts as a commit for 4n+4 rounds.
	bare, err := rctypes.NewLeaderState(erGenesis, 3, start, 5, start+2)
	require.NoError(t, err)
	r, self = turn(gone, start+3)
	require.True(t, e.ShouldTimeout(bare, r, self, previous.Round(1), nil, previous))
	r, self = turn(gone, start-1+25)
	require.False(t, e.ShouldTimeout(bare, r, self, previous.Round(1), nil, previous))

	// A newcomer and a member under another key start without a history.
	joiner := slices.Index(e.members, mustDecode(t, nodes[4].NodeID))
	require.Equal(t, -1, previous.position[joiner])
	require.False(t, silent(e, old, closing, e.members[joiner], nil, start+1))
	changed := slices.Clone(nodes)
	i := slices.IndexFunc(changed, func(n *types.NodeInfo) bool { return n.NodeID == gone.String() })
	changed[i] = &types.NodeInfo{NodeID: gone.String(), SigKey: []byte("new"), Stake: 1}
	rekeyed := epochSelector(t, 3, start, changed)
	require.False(t, silent(rekeyed, old, closing, gone, nil, start+1))
	require.EqualValues(t, start, rekeyed.Signed(rekeyed.Previous(old, closing, end, voter), nil, start)[gone.String()])

	// Too few certificates in the closed epoch, or not the epoch before.
	require.False(t, silent(e, old, closedRing(t, old, 8, 1), gone, nil, start+1))
	require.Nil(t, epochSelector(t, 4, start, nodes).Previous(old, closing, end, voter))
	require.Nil(t, e.Previous(old, nil, end, voter))
	require.Nil(t, e.Previous(nil, closing, end, voter))
	require.Nil(t, e.Previous(old, closing, end, e.members[joiner]), "a follower heard no votes")
	for name, change := range map[string]func(*rctypes.LeaderState){
		"another epoch":   func(s *rctypes.LeaderState) { s.Epoch++ },
		"another start":   func(s *rctypes.LeaderState) { s.Start++ },
		"another genesis": func(s *rctypes.LeaderState) { s.Genesis = slices.Repeat([]byte{9}, 32) },
	} {
		foreign := closing.Clone()
		change(foreign)
		require.NoError(t, foreign.Valid(), name)
		require.Nil(t, e.Previous(old, foreign, end, voter), name)
	}
}

// A late member was last heard by the longer schedule of a larger committee.
func TestEarlyTimeoutAfterTheCommitteeShrinks(t *testing.T) {
	nodes := erNodes(t, 1, 1, 1, 1, 1)
	const end = 60
	old := epochSelector(t, 2, 1, nodes)
	e := epochSelector(t, 3, end+1, nodes[:4])
	late := e.members[1]
	closing := closedRing(t, old, end, slices.Index(old.members, late))
	var r uint64
	var self peer.ID
	for r = e.start + 1; ; r++ {
		p, err := e.LeaderForParent(nil, r)
		require.NoError(t, err)
		if p == late {
			c, err := e.PredictCollector(nil, r+1)
			require.NoError(t, err)
			self = e.members[slices.IndexFunc(e.members, func(id peer.ID) bool { return id != p && id != c })]
			break
		}
	}
	previous := e.Previous(old, closing, end, self)
	for silence, want := range map[uint64]bool{9: false, 10: false, 11: true} {
		signed := e.Signed(previous, map[string]uint64{late.String(): r - silence}, e.start)
		require.Equal(t, want, e.ShouldTimeout(nil, r, self, previous.Round(1), signed, previous), "silent for %d rounds", silence)
	}
}

func TestPreviousRound(t *testing.T) {
	for _, tc := range []struct{ start, last, round, want uint64 }{
		{68, 60, 60, 67}, {68, 60, 50, 57}, {68, 60, 61, 67}, // seven unplayed rounds
		{61, 60, 59, 59},                   // none
		{50, 60, 60, 49}, {50, 60, 40, 29}, // the old epoch went on past the start
		{5, 60, 20, 1}, {1, 60, 60, 1},
	} {
		require.Equal(t, tc.want, (&Previous{start: tc.start, last: tc.last}).Round(tc.round), tc)
	}
}

func mustDecode(t *testing.T, id string) peer.ID {
	t.Helper()
	p, err := peer.Decode(id)
	require.NoError(t, err)
	return p
}
