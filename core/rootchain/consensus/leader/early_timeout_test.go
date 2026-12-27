package leader

import (
	"slices"
	"testing"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-go-base/types"
)

func TestEarlyTimeoutEvidence(t *testing.T) {
	e := erSelector(t, erNodes(t, 1, 1, 1, 1), 1, 3, &LeaderHead{})
	const r = 100
	p, err := e.LeaderForParent(nil, r)
	require.NoError(t, err)
	c, err := e.PredictCollector(nil, r+1)
	require.NoError(t, err)
	require.NotEqual(t, p, c)
	for _, id := range []peer.ID{p, c} {
		i := slices.Index(e.members, id)
		mask := byte(15 &^ (1 << i))
		self := e.members[(i+1)%4]
		s := erRing(t, 4, 1)
		for j := uint64(73); j <= 81; j++ {
			s, err = s.Next(j, []byte{mask}, 1)
			require.NoError(t, err)
		}
		// H=80 is exactly 4n+4 old. The newer carrier does not count.
		s.Records[len(s.Records)-1].Voters[0] = 15
		check := func(parent *rctypes.LeaderState, since, signed uint64) bool {
			return e.ShouldTimeout(parent, r, self, since, map[string]uint64{id.String(): signed}, nil)
		}
		require.True(t, check(s, r-9, r-9))
		require.False(t, e.ShouldTimeout(s, r, id, 1, nil, nil))
		require.False(t, check(s, r-8, 0))
		require.False(t, check(s, 1, r-8))
		require.False(t, check(s, 1, r+1))
		require.False(t, check(nil, 1, 0))
		short := s.Clone()
		short.Records = short.Records[3:]
		require.False(t, check(short, 1, 0))
		for _, j := range []int{2, 9} {
			present := s.Clone()
			present.Records[j].Voters[0] = 15
			require.False(t, check(present, 1, 0))
		}
		other := s.Clone()
		other.Epoch++
		require.False(t, check(other, 1, 0))
		old := s.Clone()
		for j := 2; j < len(old.Records); j++ {
			old.Records[j].Round--
		}
		require.False(t, check(old, 1, 0))
	}
	// The named owner is absent in all K samples but A already replaced it.
	i := slices.Index(e.members, p)
	s := erRing(t, 4, 1)
	for j := uint64(61); j < r; j++ {
		s, err = s.Next(j, []byte{15 &^ (1 << i)}, j%4+1)
		require.NoError(t, err)
	}
	require.False(t, e.ShouldTimeout(s, r, c, 1, nil, nil))
}

func TestEarlyTimeoutDroppedBlocks(t *testing.T) {
	// Omit the light voter from every QC. A lost proposal still elicits
	// timeouts from everyone. Even a non-collector sees these.
	e := erSelector(t, erNodes(t, 3, 2, 2, 2, 1), 1, 7, &LeaderHead{})
	light := slices.IndexFunc(e.nodes, func(n *types.NodeInfo) bool { return n.Stake == 1 })
	s := erRing(t, 5, 1)
	observer := e.members[(light+1)%len(e.members)]
	signed := make(map[string]uint64)
	early := 0
	for r := uint64(2); r <= 1400; r++ {
		if e.ShouldTimeout(s, r, observer, 1, nil, nil) {
			early++
			require.False(t, e.ShouldTimeout(s, r, e.members[light], 1, nil, nil))
		}
		require.False(t, e.ShouldTimeout(s, r, observer, 1, signed, nil))
		if r%7 == 0 {
			signed[e.nodes[light].NodeID] = r
			continue
		}
		p, err := e.LeaderForParent(s, r)
		require.NoError(t, err)
		s, err = s.Next(r, []byte{31 &^ (1 << light)}, uint64(slices.Index(e.members, p)+1))
		require.NoError(t, err)
	}
	require.Positive(t, early)
}
