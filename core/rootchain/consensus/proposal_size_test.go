package consensus

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"maps"
	"math/rand/v2"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-go-base/types"

	"github.com/unicitynetwork/bft-core/core/network"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/leader"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/testutils"
	"github.com/unicitynetwork/bft-core/internal/testutils/logger"
)

func TestLongestGap(t *testing.T) {
	// all rounds from start to parent, without the missing ones
	history := func(start, parent uint64, missing ...uint64) (h drctypes.LeaderHistory) {
		for r := start; r <= parent; r++ {
			if !slices.Contains(missing, r) {
				h = append(h, drctypes.LeaderRecord{Round: r})
			}
		}
		return h
	}
	for name, test := range map[string]struct {
		round, parent uint64
		history       drctypes.LeaderHistory
		want          uint64
	}{
		"none":                       {101, 100, history(60, 100), 0},
		"silent leaders":             {101, 98, history(60, 98, 80, 81, 84), 2},
		"before the proposal":        {104, 100, history(60, 100), 3},
		"in the window":              {101, 98, history(60, 98, 80, 81, 82, 83), 4},
		"at the start of the window": {101, 100, history(60, 100, 69, 70, 71), 3},
		"half before the window":     {101, 100, history(60, 100, 67, 68, 69, 70), 2},
		"longer than the window":     {140, 60, history(50, 60), sizeWindow},
		"moving out of the window": {140, 139, history(50, 139, slices.Collect(func(yield func(uint64) bool) {
			for r := uint64(80); r < 113 && yield(r); r++ {
			}
		})...), 5},
		"the start of an epoch":              {42, 41, history(40, 41), 0},
		"the first rounds of an epoch":       {46, 44, history(40, 44, 41, 42, 43), 3},
		"the first block":                    {41, 40, nil, 0},
		"the first block after three rounds": {44, 40, nil, 3},
		"the first rounds of the chain":      {3, 2, nil, 0},
	} {
		t.Run(name, func(t *testing.T) { require.Equal(t, test.want, longestGap(test.round, test.parent, test.history)) })
	}
}

func TestSizeLimit(t *testing.T) {
	const full = network.OrdinaryProposalSize
	for gap, want := range []uint64{0, 0, 0, full, full, full, full / 2, full / 2, full / 2, full / 4, full / 4, full / 4, full / 4} {
		limit, ok := sizeLimit(uint64(gap))
		require.Equal(t, want, limit, "%d rounds", gap)
		require.Equal(t, want > 0, ok, "%d rounds", gap)
	}
}

// Every window has one turn, and the turns meet every leader of a fixed rotation, whatever the committee's size.
func TestLargeRequestTurn(t *testing.T) {
	const windows = 2000
	var turns []uint64
	for w := range uint64(windows) {
		n := 0
		for r := w * sizeWindow; r < (w+1)*sizeWindow; r++ {
			if turn, ok := largeRequestTurn(r); ok {
				require.Equal(t, w, turn)
				turns = append(turns, r)
				n++
			}
		}
		require.Equal(t, 1, n)
	}
	for n := uint64(1); n <= 100; n++ {
		met := map[uint64]bool{}
		for _, round := range turns {
			met[round%n] = true
		}
		require.Len(t, met, int(n), "%d leaders", n)
	}
}

func sizedRequest(id types.PartitionID, size int) *irChange {
	return &irChange{Req: &drctypes.IRChangeReq{Partition: id, Requests: []*certification.BlockCertificationRequest{{PartitionID: id, ZkProof: make([]byte, size)}}}}
}

func requestIDs(requests map[types.PartitionShardID]*irChange) (ids []types.PartitionID) {
	for key := range requests {
		ids = append(ids, key.PartitionID)
	}
	slices.Sort(ids)
	return ids
}

func TestTakeWaiting(t *testing.T) {
	const limit = network.OrdinaryProposalSize
	turnRound := func(turn uint64) uint64 {
		for r := turn * sizeWindow; ; r++ {
			if _, ok := largeRequestTurn(r); ok {
				return r
			}
		}
	}
	round := turnRound(10)
	for name, test := range map[string]struct {
		round, limit uint64
		sizes        map[types.PartitionID]int
		want         []types.PartitionID
	}{
		"ordinary requests":              {round, limit, map[types.PartitionID]int{1: 1000, 2: 200_000}, []types.PartitionID{1, 2}},
		"a large one waits":              {round + 1, limit, map[types.PartitionID]int{1: 1000, 2: 200_000, 3: 300_000}, []types.PartitionID{1, 2}},
		"a large one alone in its round": {round, limit, map[types.PartitionID]int{1: 1000, 2: 300_000}, []types.PartitionID{2}},
		"nothing if only large ones":     {round + 1, limit, map[types.PartitionID]int{2: 300_000}, nil},
		"one may have the limit's size":  {round + 1, limit, map[types.PartitionID]int{1: int(limit) - 1000}, []types.PartitionID{1}},
		"a lower limit":                  {round + 1, limit / 2, map[types.PartitionID]int{1: 1000, 2: 120_000, 3: 200_000}, []types.PartitionID{1, 2}},
		"over a lower limit, alone":      {round, limit / 2, map[types.PartitionID]int{1: 1000, 2: 120_000, 3: 200_000}, []types.PartitionID{3}},
	} {
		t.Run(name, func(t *testing.T) {
			requests, all := map[types.PartitionShardID]*irChange{}, []types.PartitionID{}
			for id, size := range test.sizes {
				requests[types.PartitionShardID{PartitionID: id}] = sizedRequest(id, size)
				all = append(all, id)
			}
			waiting := takeWaiting(test.round, test.limit, requests, logger.NOP())
			require.Equal(t, test.want, requestIDs(requests))
			slices.Sort(all)
			left := append(requestIDs(requests), requestIDs(waiting)...)
			slices.Sort(left)
			require.Equal(t, all, left)
		})
	}

	// Whoever waits beside others is drawn sooner or later, also if they change from turn to turn, and at about the same rate.
	drawn := map[types.PartitionID]int{}
	draw := func(round uint64, size int, ids ...types.PartitionID) {
		requests := map[types.PartitionShardID]*irChange{}
		for _, id := range ids {
			requests[types.PartitionShardID{PartitionID: id}] = sizedRequest(id, size)
		}
		takeWaiting(round, limit, requests, logger.NOP())
		require.Len(t, requests, 1)
		drawn[requestIDs(requests)[0]]++
	}
	for turn := range uint64(200) {
		draw(turnRound(turn), 300_000, 1+types.PartitionID(turn%2)*2, 2) // 1 and 2, then 3 and 2
	}
	require.InDelta(t, 100, drawn[2], 25)
	require.InDelta(t, 50, drawn[1], 20)
	require.InDelta(t, 50, drawn[3], 20)
	clear(drawn)
	for r := range uint64(400) {
		draw(r, 200_000, 11, 12, 13, 14)
	}
	for id := types.PartitionID(11); id <= 14; id++ {
		require.InDelta(t, 100, drawn[id], 30, "shard %d", id)
	}
}

// A request that waits stays in the buffer for the next proposal of this root, and its shard's timeout is proposed.
func TestWaitingRequestStaysInTheBuffer(t *testing.T) {
	buffer := NewIrReqBuffer(logger.NOP())
	one, two := types.PartitionShardID{PartitionID: 1}, types.PartitionShardID{PartitionID: 2}
	buffer.irChgReqBuffer[one], buffer.irChgReqBuffer[two] = sizedRequest(1, 10), sizedRequest(2, 300_000)
	round := uint64(1)
	if _, ok := largeRequestTurn(round); ok {
		round++
	}
	buffer.choose = func(requests map[types.PartitionShardID]*irChange) map[types.PartitionShardID]*irChange {
		return takeWaiting(round, network.OrdinaryProposalSize, requests, logger.NOP())
	}
	payload := buffer.GeneratePayload([]*storage.ShardInfo{{PartitionID: 2}}, eligible)
	require.Len(t, payload.Requests, 2)
	require.Equal(t, &drctypes.IRChangeReq{Partition: 2, CertReason: drctypes.T2Timeout}, payload.Requests[0])
	require.Equal(t, types.PartitionID(1), payload.Requests[1].Partition)
	require.Equal(t, []types.PartitionID{2}, requestIDs(buffer.irChgReqBuffer))
	buffer.choose = nil
	require.Len(t, buffer.GeneratePayload(nil, eligible).Requests, 1)
	require.Empty(t, buffer.irChgReqBuffer)
}

// sizeSim runs the leaders' choice over many rounds with the schedule and the chain history of the roots. A proposal over capacity reaches
// nobody. The next leader collects the votes, so if it is offline or silent, or if its own proposal is lost and its vote is not in the timeout
// certificate, the round is lost too. A shard has its next request after its last one is committed, by two consecutive rounds. If it has no
// certificate for simT2 rounds and its request is not proposed, its timeout is, and once that is committed the shard needs a round to build a
// new request.
type sizeSim struct {
	schedule *leader.EpochReputation
	ids      []peer.ID
	quorum   int
	offline  map[int]bool
	silent   func(round uint64) bool // whether the round's leader does nothing in it
	capacity uint64
	shards   map[types.PartitionID]int                     // request size
	offers   func(round uint64, id types.PartitionID) bool // whether the shard has a request in the round
	last     map[types.PartitionID]uint64                  // its last certificate, of a request or of a timeout
	ready    map[types.PartitionID]uint64                  // the first round with its next request
	commits  map[types.PartitionID][]uint64
	blocks   map[uint64]*simBlock
	high     []uint64 // round of the highest certificate each root has
	round    uint64
	lost     int
	rng      *rand.Rand
}

const simT2 = 4

type simBlock struct {
	parent    uint64
	committed uint64
	ring      *drctypes.LeaderState
	requests  []types.PartitionID
	timeouts  []types.PartitionID
}

func newSizeSim(t *testing.T, roots int, capacity uint64, shards map[types.PartitionID]int) *sizeSim {
	_, nodes := testutils.CreateTestNodes(t, roots)
	slices.SortFunc(nodes, func(a, b *types.NodeInfo) int { return strings.Compare(a.NodeID, b.NodeID) })
	s := &sizeSim{quorum: 2*roots/3 + 1, offline: map[int]bool{}, silent: func(uint64) bool { return false }, capacity: capacity, shards: shards, last: map[types.PartitionID]uint64{}, ready: map[types.PartitionID]uint64{},
		offers:  func(uint64, types.PartitionID) bool { return true },
		commits: map[types.PartitionID][]uint64{}, high: slices.Repeat([]uint64{1}, roots), round: 1, rng: rand.New(rand.NewPCG(1, uint64(roots)))}
	for _, n := range nodes {
		n.Stake = 1
		id, err := peer.Decode(n.NodeID)
		require.NoError(t, err)
		s.ids = append(s.ids, id)
	}
	genesis := make([]byte, 32)
	var err error
	s.schedule, err = leader.NewEpochReputation(genesis, 2, 1, uint64(s.quorum), nodes, func() (leader.LeaderHead, error) { return leader.LeaderHead{}, nil })
	require.NoError(t, err)
	ring, err := drctypes.NewLeaderState(genesis, 2, 1, uint64(roots), 1)
	require.NoError(t, err)
	s.blocks = map[uint64]*simBlock{1: {ring: ring}}
	return s
}

func (s *sizeSim) leader(t *testing.T, parent, round uint64) int {
	id, err := s.schedule.LeaderForParent(s.blocks[parent].ring, round)
	require.NoError(t, err)
	return slices.Index(s.ids, id)
}

func (s *sizeSim) run(t *testing.T, rounds int) {
	for range rounds {
		s.round++
		if !s.propose(t) {
			s.lost++
		}
	}
}

func (s *sizeSim) propose(t *testing.T) bool {
	var online []int
	for i := range s.ids {
		if !s.offline[i] {
			online = append(online, i)
		}
	}
	s.rng.Shuffle(len(online), func(i, j int) { online[i], online[j] = online[j], online[i] })
	parent := slices.Max(s.high)
	if parent+1 != s.round { // after a timeout: the highest certificate of a quorum
		parent = 0
		for _, i := range online[:s.quorum] {
			parent = max(parent, s.high[i])
		}
		for _, i := range online {
			s.high[i] = max(s.high[i], parent)
		}
	}
	l := s.leader(t, parent, s.round)
	if s.offline[l] || s.silent(s.round) || s.high[l] < parent || s.leader(t, s.high[l], s.round) != l {
		return false
	}
	parent = s.high[l]
	p := s.blocks[parent]
	pending := map[types.PartitionID]bool{}
	for r := parent; r > p.committed; r = s.blocks[r].parent {
		for _, id := range slices.Concat(s.blocks[r].requests, s.blocks[r].timeouts) {
			pending[id] = true
		}
	}
	requests := map[types.PartitionShardID]*irChange{}
	for id, size := range s.shards {
		if !pending[id] && s.ready[id] <= s.round && s.offers(s.round, id) {
			requests[types.PartitionShardID{PartitionID: id}] = sizedRequest(id, size)
		}
	}
	if limit, ok := sizeLimit(longestGap(s.round, parent, p.ring.Records)); ok {
		takeWaiting(s.round, limit, requests, logger.NOP())
	}
	b := &simBlock{parent: parent, committed: p.committed, requests: requestIDs(requests)}
	for id := range s.shards {
		if !pending[id] && s.round-s.last[id] >= simT2 && !slices.Contains(b.requests, id) {
			b.timeouts = append(b.timeouts, id)
		}
	}
	var size uint64
	for _, r := range requests {
		size += uint64(len(r.Req.Requests[0].ZkProof))
	}
	if size > s.capacity {
		return false
	}
	voters := make([]byte, (len(s.ids)+7)/8)
	for _, i := range online {
		voters[i/8] |= 1 << (i % 8)
		s.high[i] = max(s.high[i], parent)
	}
	var err error
	b.ring, err = p.ring.Next(s.round, voters, uint64(l+1))
	require.NoError(t, err)
	if p.parent+1 == parent && p.parent > p.committed {
		for r := p.parent; r > p.committed; r = s.blocks[r].parent {
			for _, id := range s.blocks[r].requests {
				s.last[id], s.ready[id] = s.round, s.round+1
				s.commits[id] = append(s.commits[id], s.round)
			}
			for _, id := range s.blocks[r].timeouts {
				s.last[id], s.ready[id] = s.round, s.round+2
			}
		}
		b.committed = p.parent
	}
	s.blocks[s.round] = b
	next := s.leader(t, s.round, s.round+1)
	if s.offline[next] || s.silent(s.round+1) {
		return false
	}
	s.high[next] = s.round
	return true
}

// The longest run of rounds without a certificate for the shard.
func (s *sizeSim) longestWait(id types.PartitionID) uint64 {
	at, wait := uint64(0), uint64(0)
	for _, r := range append(slices.Clone(s.commits[id]), s.round) {
		wait, at = max(wait, r-at), r
	}
	return wait
}

func TestRequestsOverManyRounds(t *testing.T) {
	const rounds = 3000
	type sizes = map[types.PartitionID]int
	type waits = map[types.PartitionID]uint64
	same := func(ids types.PartitionID, value int) sizes {
		m := sizes{}
		for id := types.PartitionID(1); id <= ids; id++ {
			m[id] = value + int(id)
		}
		return m
	}
	all := func(ids types.PartitionID, value uint64) waits {
		m := waits{}
		for id := types.PartitionID(1); id <= ids; id++ {
			m[id] = value
		}
		return m
	}
	mixed, large := sizes{1: 200_000, 2: 400_000, 3: 1_200_000}, sizes{1: 2000, 2: 500_000, 3: 1_000_000}
	for name, test := range map[string]struct {
		roots    int
		capacity uint64
		shards   sizes
		waits    waits // at most; a shard that is not here is never certified
		lost     int   // at most
		offline  []int
		silent   func(round uint64) bool
		offers   func(round uint64, id types.PartitionID) bool
	}{
		"all fit":                             {roots: 8, capacity: 2_000_000, shards: large, waits: all(3, 4)},
		"one never fits":                      {roots: 8, capacity: 1_000_000, shards: sizes{1: 2000, 2: 3000, 3: 3_000_000}, waits: all(2, 12), lost: rounds / 8},
		"one fits only alone, one never":      {roots: 8, capacity: 450_000, shards: mixed, waits: waits{1: 12, 2: 800}, lost: rounds / 8},
		"the same with 4 roots":               {roots: 4, capacity: 450_000, shards: mixed, waits: waits{1: 12, 2: 800}, lost: rounds / 8},
		"the same with 6 roots":               {roots: 6, capacity: 450_000, shards: mixed, waits: waits{1: 12, 2: 800}, lost: rounds / 8},
		"the same with 32 roots, one offline": {roots: 32, capacity: 450_000, offline: []int{5}, shards: mixed, waits: waits{1: 20, 2: 800}, lost: rounds / 8},
		"two ordinary ones fit one at a time": {roots: 8, capacity: 200_000, shards: sizes{1: 2000, 2: 120_000, 3: 120_001}, waits: all(3, 40), lost: rounds / 30},
		"the same with 4 roots, one offline":  {roots: 4, capacity: 200_000, offline: []int{0}, shards: sizes{1: 2000, 2: 120_000, 3: 120_001}, waits: all(3, 60), lost: rounds / 20},
		"ten ordinary ones fit one at a time": {roots: 8, capacity: 200_000, shards: same(10, 120_000), waits: all(10, 150), lost: rounds / 4},
		"an ordinary one never fits":          {roots: 8, capacity: 150_000, shards: sizes{1: 2000, 2: 100_000, 3: 200_000}, waits: all(2, 20), lost: rounds / 4},
		"many together do not fit":            {roots: 8, capacity: 2_000_000, shards: same(11, 200_000), waits: all(11, 60), lost: rounds / 8},
		"others beside it in every window": {roots: 8, capacity: 450_000, shards: sizes{1: 2000, 2: 400_000, 3: 400_001, 4: 400_002}, waits: waits{1: 12, 2: 800, 3: 800, 4: 800}, lost: rounds / 8,
			offers: func(round uint64, id types.PartitionID) bool {
				return id == 1 || id == 3 || (id == 2) == (round/sizeWindow%2 == 0)
			}},
		"one root offline":             {roots: 8, capacity: 2_000_000, offline: []int{3}, shards: large, waits: all(3, 200), lost: rounds / 30},
		"two roots offline":            {roots: 8, capacity: 2_000_000, offline: []int{3, 4}, shards: large, waits: all(3, 200), lost: rounds / 30},
		"a silent leader now and then": {roots: 8, capacity: 2_000_000, shards: large, waits: all(3, 8), lost: 2 * rounds / 10, silent: func(r uint64) bool { return r%10 == 0 }},
		"two silent leaders in a row now and then": {roots: 8, capacity: 2_000_000, shards: large, waits: waits{1: 12, 2: 3 * sizeWindow, 3: 3 * sizeWindow}, lost: 3 * rounds / 100,
			silent: func(r uint64) bool { return r%100 < 2 }},
	} {
		t.Run(name, func(t *testing.T) {
			s := newSizeSim(t, test.roots, test.capacity, test.shards)
			for _, i := range test.offline {
				s.offline[i] = true
			}
			if test.silent != nil {
				s.silent = test.silent
			}
			if test.offers != nil {
				s.offers = test.offers
			}
			s.run(t, rounds)
			t.Logf("%d rounds lost", s.lost)
			assert.LessOrEqual(t, s.lost, test.lost)
			for id := range test.shards {
				t.Logf("shard %d: %d certificates, longest wait %d rounds", id, len(s.commits[id]), s.longestWait(id))
				if limit, ok := test.waits[id]; ok {
					assert.LessOrEqual(t, s.longestWait(id), limit, "shard %d", id)
				} else {
					assert.Empty(t, s.commits[id], "shard %d", id)
				}
			}
			// once everything fits, everything is certified and no round is lost
			s.capacity, s.offline, s.silent, s.offers = 1<<30, map[int]bool{}, func(uint64) bool { return false }, func(uint64, types.PartitionID) bool { return true }
			s.run(t, 10*sizeWindow)
			lost, before := s.lost, map[types.PartitionID]int{}
			for id := range test.shards {
				before[id] = len(s.commits[id])
			}
			s.run(t, 100)
			require.Equal(t, lost, s.lost)
			for id := range test.shards {
				require.Greater(t, len(s.commits[id]), before[id]+20, "shard %d", id)
			}
		})
	}
}

// Running roots, and proposals over a size that never arrive. Every proposal follows the rule for the chain it extends, one shard goes on
// while the other one's large request waits, and once that arrives it is certified too. A shard whose timeout is certified needs a while to
// build its next request.
func TestRootsGoOnWhileALargeRequestWaits(t *testing.T) {
	rootsGoOnWhileALargeRequestWaits(t, 100*time.Millisecond, 0, 2*time.Second, 3*time.Minute)
}

// The same at the round length of a network, and with one root offline.
func TestRootsGoOnWhileALargeRequestWaitsAtFullLength(t *testing.T) {
	if os.Getenv("BFT_LARGE_REQUESTS_LIVE") == "" {
		t.Skip("set BFT_LARGE_REQUESTS_LIVE=1: four roots for several minutes")
	}
	for name, offline := range map[string][]string{"all roots": nil, "one root offline": {"c"}} {
		t.Run(name, func(t *testing.T) {
			rootsGoOnWhileALargeRequestWaits(t, 800*time.Millisecond, 500*time.Millisecond, 3*time.Second, 20*time.Minute, offline...)
		})
	}
}

func rootsGoOnWhileALargeRequestWaits(t *testing.T, round, short, timeout, wait time.Duration, offline ...string) {
	c := newEqualLiveRate(t, timeout, 2*round, traceTopology(t, "tns"), nil, "H", "a", "b", "c")
	var online []string
	for _, n := range c.nodes {
		n.r.manager.pacemaker.shortRoundLen = short
		if !slices.Contains(offline, n.name) {
			online = append(online, n.name)
		}
	}
	const proof = 400_000
	var capacity atomic.Uint64
	capacity.Store(proof)
	type proposal struct {
		parent uint64
		sizes  []uint64
	}
	var mu sync.Mutex
	proposals := map[uint64]proposal{}
	base := c.net.getFilter()
	c.net.setFilter(func(from, to peer.ID, msg any) bool {
		p, ok := msg.(*abdrc.ProposalMsg)
		if !ok {
			return base(from, to, msg)
		}
		seen := proposal{parent: p.Block.GetParentRound()}
		var total uint64
		for _, r := range p.Block.Payload.Requests {
			size, err := encodedSize(r)
			if err != nil {
				return true
			}
			total += size
			if r.CertReason != drctypes.T2Timeout {
				seen.sizes = append(seen.sizes, size)
			}
		}
		mu.Lock()
		proposals[p.Block.Round] = seen
		mu.Unlock()
		return from != to && total > capacity.Load() || base(from, to, msg)
	})
	c.start(online...)
	c.warm(3, online...)
	shards := liveShards(c, false)
	require.Len(t, shards, 2)
	submit := func(s liveShard, hash []byte, proof []byte) {
		for _, name := range []string{"H", "a"} {
			r := c.nodes[c.idx(name)].r
			if view, enabled, err := r.manager.RequestView(s.partition, s.shard); err == nil && enabled {
				_ = r.manager.RequestCertification(t.Context(), *signedShardRequest(t, r, s, view, hash, proof, view.Reference().Time, 0))
			}
		}
	}
	establish(t, c, "H", shards, func(name string, req *IRChangeRequest) error {
		return c.nodes[c.idx(name)].r.manager.RequestCertification(t.Context(), *req)
	})
	large, other := shards[0], shards[1]
	watched := c.nodes[c.idx("H")].r.manager
	next := func(s liveShard) []byte {
		h := sha256.Sum256(append(binary.BigEndian.AppendUint64(nil, uint64(s.partition)), shardHash(watched, s)...))
		return h[:]
	}
	largeRounds := func() (rounds []uint64) {
		mu.Lock()
		defer mu.Unlock()
		for r, p := range proposals {
			if len(p.sizes) > 0 && slices.Max(p.sizes) > network.OrdinaryProposalSize {
				rounds = append(rounds, r)
			}
		}
		slices.Sort(rounds)
		return rounds
	}
	type progress struct {
		hash              []byte
		certified         uint64 // round of the last certificate
		since             time.Time
		requests, repeats int
	}
	at := map[types.PartitionID]*progress{}
	step := func(s liveShard, proof []byte) *progress {
		p := at[s.partition]
		hash, certified := watchedShardCertificate(watched, s)
		switch {
		case p == nil:
			p = &progress{hash: hash, certified: certified}
			at[s.partition] = p
		case !bytes.Equal(hash, p.hash):
			p.hash, p.certified, p.since = hash, certified, time.Now()
			p.requests++
		case certified != p.certified:
			p.certified, p.since = certified, time.Now()
			p.repeats++
		}
		if time.Since(p.since) > round/2 {
			submit(s, next(s), proof)
		}
		return p
	}
	proofBytes := make([]byte, proof)
	require.Eventually(t, func() bool {
		waiting, others := step(large, proofBytes), step(other, nil)
		require.Zero(t, waiting.requests)
		return len(largeRounds()) >= 3 && others.requests >= 10 && waiting.repeats > 0
	}, wait, 50*time.Millisecond, "the large request is proposed again, and the other shard goes on")
	capacity.Store(10 * proof)
	require.Eventually(t, func() bool {
		step(other, nil)
		return step(large, proofBytes).requests > 0
	}, wait, 50*time.Millisecond, "the large request is certified once it arrives")
	t.Logf("large %+v, other %+v, %d proposals", at[large.partition], at[other.partition], len(proposals))
	c.stopAll()
	misses := func(s liveShard, reason string) (n float64) {
		for _, name := range online {
			n += counterValue(t, c.nodes[c.idx(name)].r.manager.requestMissCnt.WithLabelValues((&requestMiss{partition: s.partition, shard: s.shard}).labels(reason)...))
		}
		return n
	}
	require.NotZero(t, misses(large, missLeftOut))
	require.NotZero(t, misses(large, missNotCertified))

	mu.Lock()
	defer mu.Unlock()
	anchor := watched.epochAnchor.Slot
	waited := 0
	for _, round := range slices.Sorted(maps.Keys(proposals)) {
		p := proposals[round]
		chain := map[uint64]bool{}
		for r := p.parent; r > anchor; r = proposals[r].parent {
			chain[r] = true
			if _, ok := proposals[r]; !ok {
				break
			}
		}
		missing, gap := uint64(0), uint64(0)
		for r := max(anchor+1, round-min(round, sizeWindow)); r < round; r++ {
			if missing++; chain[r] {
				missing = 0
			}
			gap = max(gap, missing)
		}
		limit, ok := sizeLimit(gap)
		if !ok {
			continue
		}
		waited++
		var total uint64
		for _, size := range p.sizes {
			total += size
		}
		if total > limit {
			_, turn := largeRequestTurn(round)
			require.True(t, turn, "round %d", round)
			require.Len(t, p.sizes, 1, "round %d", round)
		}
	}
	require.NotZero(t, waited)
}
