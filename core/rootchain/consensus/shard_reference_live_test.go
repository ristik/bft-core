package consensus

import (
	"context"
	"encoding/binary"
	"maps"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"
	q3format "github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/testutils"
	"github.com/unicitynetwork/bft-core/internal/testutils/identityfix"
	"github.com/unicitynetwork/bft-go-base/types"
)

// hiddenCertificates makes a proposal now and then reach nobody, with everything else its leader says about the certificate it carries: the
// leader commits a change of the shard with that certificate, the others time the round out and go on from the one before (round 4853 of a test network).
type hiddenCertificates struct {
	mu      sync.Mutex
	on      bool
	last    uint64             // the round of the last proposal hidden
	hidden  map[uint64]peer.ID // round of a certificate only this root has
	votes   map[uint64]map[string]blockVote
	seen    map[uint64]map[peer.ID]bool // who was sent the proposal of the round
	expired map[uint64]bool             // rounds a root timed out
	loaded  map[uint64]bool             // rounds whose block has a request or timeout of the shard
	epoch2  firstCommits
}

// firstCommits stops the successor epoch at its first commit and at the next one: the first proposal with a certificate that commits the
// block reaches the roots, the votes for it and for everything after it do not until the stop is over. One root has no part in the epoch
// before the first stop: no proposal before the one that shows the commit reaches it or comes from it. It catches up in one of two ways: at
// the first stop, by executing the epoch's first blocks on its own state, or at the second one, where it takes over the others' committed
// state because every reply about an earlier one is lost.
type firstCommits struct {
	spare     func(from peer.ID, round uint64) peer.ID // a root that leads neither the round nor the two after it
	leads     bool                                     // the root without a part is the epoch's first leader, so the first round times out
	takesOver bool                                     // it catches up at the second stop, with the others' state
	opened    uint64                                   // the round of the epoch's first proposal
	behind    peer.ID
	stops     []commitStop
	over      int             // how many of the stops are over
	sent      map[uint64]bool // the committed rounds of epoch 2 whose state reached the root without a part
}

// commitStop is a committed block and the first proposal that shows its commit.
type commitStop struct{ round, carrier uint64 }

func (f *firstCommits) drop(from, to peer.ID, msg any) bool {
	stopped := len(f.stops) > f.over
	switch m := msg.(type) {
	case *abdrc.ProposalMsg:
		if m.Block.Epoch != 2 || stopped || len(f.stops) == 2 {
			return false
		}
		if f.behind == "" {
			f.opened, f.behind = m.Block.Round, from
			if !f.leads {
				f.behind = f.spare(from, m.Block.Round)
			}
		}
		if qc := m.Block.Qc; qc != nil {
			if round := qc.LedgerCommitInfo.RootChainRoundNumber; round != 0 && (len(f.stops) == 0 || round > f.stops[0].round) {
				f.stops = append(f.stops, commitStop{round, m.Block.Round})
			}
		}
		return len(f.stops) == 0 && (to == f.behind || from == f.behind)
	case *abdrc.VoteMsg:
		return stopped && m.VoteInfo.Epoch == 2 && m.VoteInfo.RoundNumber >= f.stops[len(f.stops)-1].carrier
	case *abdrc.StateMsg:
		if f.behind == "" || to != f.behind || m.CommittedHead == nil {
			return false
		}
		head := m.CommittedHead
		// the state at the epoch's start has the anchor in place of the block
		successor := head.Anchor == nil && head.Block.Epoch == 2
		if len(f.stops) == 0 || f.takesOver && (!successor || len(f.stops) < 2 || head.Block.Round < f.stops[1].round) {
			return true
		}
		if successor {
			f.sent[head.Block.Round] = true
		}
	}
	return false
}

// blockVote is a vote: the block, named by its parent and time, and the state the voter computed. Two blocks of one round are possible: the
// root with a hidden certificate can take another root for the leader for a while.
type blockVote struct {
	parent, time uint64
	state        string
}

func (h *hiddenCertificates) drop(from, to peer.ID, msg any) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	hides := func(qc *rctypes.QuorumCert) bool { return qc != nil && h.hidden[qc.GetRound()] == from && from != to }
	held := h.epoch2.drop(from, to, msg)
	switch m := msg.(type) {
	case *abdrc.ProposalMsg:
		if qc := m.Block.Qc; h.on && qc != nil && qc.GetRound()+1 == m.Block.Round && h.loaded[m.Block.Round-2] && m.Block.Round > h.last+10 {
			h.hidden[qc.GetRound()], h.last = from, m.Block.Round
		}
		if held || hides(m.Block.Qc) {
			return true
		}
		if h.seen[m.Block.Round] == nil {
			h.seen[m.Block.Round] = map[peer.ID]bool{}
		}
		h.seen[m.Block.Round][to] = true
		h.loaded[m.Block.Round] = len(m.Block.Payload.Requests) > 0
	case *abdrc.VoteMsg:
		if h.votes[m.VoteInfo.RoundNumber] == nil {
			h.votes[m.VoteInfo.RoundNumber] = map[string]blockVote{}
		}
		h.votes[m.VoteInfo.RoundNumber][m.Author] = blockVote{m.VoteInfo.ParentRoundNumber, m.VoteInfo.Timestamp, string(m.VoteInfo.CurrentRootHash)}
		return held || hides(m.HighQc)
	case *abdrc.TimeoutMsg:
		h.expired[m.Timeout.Round] = true
		return hides(m.Timeout.HighQc)
	}
	return held
}

// certificateShard is the shard's validators: they know nothing but the certificates the roots hand out, and sign for the newest.
type certificateShard struct {
	c    *rulesCluster
	mu   sync.Mutex
	luc  *certification.CertificationResponse
	wake chan struct{}
	// sent lists what each root handed out, record by record
	sent map[*rulesRoot]map[sealedRecord][]rctypes.ShardReference
}

// sealedRecord is a record in the root epoch it is certified in: the first block of an epoch certifies the last record of the one before again.
type sealedRecord struct {
	bytes string
	epoch uint64
}

func (s *certificateShard) certificate(r *rulesRoot, cr *certification.CertificationResponse) {
	raw, err := types.Cbor.Marshal([]any{cr.UC.InputRecord, cr.Technical})
	if err != nil {
		panic(err)
	}
	seal := cr.UC.UnicitySeal
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sent[r] == nil {
		s.sent[r] = map[sealedRecord][]rctypes.ShardReference{}
	}
	record := sealedRecord{string(raw), seal.Epoch}
	s.sent[r][record] = append(s.sent[r][record], rctypes.ShardReference{Round: seal.RootChainRoundNumber, Time: seal.Timestamp, Epoch: seal.Epoch})
	if s.luc == nil || cr.UC.GetRootRoundNumber() > s.luc.UC.GetRootRoundNumber() {
		s.luc = cr
		select {
		case s.wake <- struct{}{}:
		default:
		}
	}
}

// run answers every new certificate with a request for the next shard round, but leaves every fifth round to the timeout.
func (s *certificateShard) run(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.wake:
		}
		s.mu.Lock()
		last := s.luc
		s.mu.Unlock()
		if last.Technical.Round%5 == 0 {
			continue
		}
		hash := make([]byte, 32)
		binary.BigEndian.PutUint64(hash, last.Technical.Round)
		ir := &types.InputRecord{Version: 1, PreviousHash: last.UC.InputRecord.Hash, Hash: hash, BlockHash: hash, SummaryValue: []byte{1},
			RoundNumber: last.Technical.Round, Epoch: last.Technical.Epoch, Timestamp: last.UC.UnicitySeal.Timestamp}
		var reqs []*certification.BlockCertificationRequest
		for _, node := range s.c.shardNodes {
			reqs = append(reqs, testutils.CreateBlockCertificationRequest(s.c.t, ir, 8, node))
		}
		for _, r := range s.c.roots {
			_ = r.cm.RequestCertification(ctx, IRChangeRequest{Partition: 8, Reason: Quorum, RootEpoch: r.cm.InstalledRootEpoch(),
				Requests: reqs})
		}
	}
}

// heldState is what a root holds at a stop: the committed block and its shard, and the reference the block that shows the commit judges the
// shard's requests and timeouts against.
type heldState struct {
	time            uint64
	opens           bool // the block is the epoch's first one, and not a later one that commits it too
	state           string
	assignmentStart uint64
	record          string // as certificateShard names it
	reference, next rctypes.ShardReference
}

func readHeldState(t *testing.T, store *storage.BlockStore, stop commitStop) heldState {
	t.Helper()
	key := types.PartitionShardID{PartitionID: 8, ShardID: types.ShardID{}.Key()}
	block, err := store.Block(stop.round)
	require.NoError(t, err)
	next, err := store.Block(stop.carrier)
	require.NoError(t, err)
	si := block.ShardState.States[key]
	record, err := types.Cbor.Marshal([]any{si.IR, si.TR})
	require.NoError(t, err)
	return heldState{time: block.BlockData.Timestamp, opens: block.BlockData.Anchor != nil, state: string(block.RootHash),
		assignmentStart: si.AssignmentStart, record: string(record), reference: si.Reference, next: next.ShardState.States[key].Reference}
}

// Four roots with real signatures, one shard that sees only what they hand out, a real epoch change, and now and then a certificate that
// only one root has, which therefore commits before the others and with an earlier seal. All of them compute the same state for every block
// and, once they are back in step, accept every request and timeout of the shard; each record ends up certified by every root with the same seal, the one the shard's next request
// is accepted with, on both sides of the epoch change. One root hears nothing of the new epoch's start and takes over the others' state.
func TestLiveRootsThatCommitAtDifferentMomentsAgreeAndCertifyWithOneSeal(t *testing.T) {
	liveRootsAgreeAndCertifyWithOneSeal(t, false)
}

// The same when nobody hears the first leader of the new epoch: its round times out and another root opens the epoch. The first leader
// catches up by executing the epoch's first blocks on its own state.
func TestLiveRootsAgreeAndCertifyWithOneSealWhenTheFirstLeaderOfTheEpochIsSilent(t *testing.T) {
	liveRootsAgreeAndCertifyWithOneSeal(t, true)
}

func liveRootsAgreeAndCertifyWithOneSeal(t *testing.T, silentFirstLeader bool) {
	h := &hiddenCertificates{hidden: map[uint64]peer.ID{}, votes: map[uint64]map[string]blockVote{}, seen: map[uint64]map[peer.ID]bool{},
		expired: map[uint64]bool{}, loaded: map[uint64]bool{}}
	c := newRulesClusterWith(t, q3format.Q3ConfigCheckpointConsent, nil, false, func(c *rulesCluster) {
		c.shardSeats, c.shardT2, c.localTimeout = 4, 900*time.Millisecond, time.Second
	})
	h.epoch2 = firstCommits{leads: silentFirstLeader, takesOver: !silentFirstLeader, sent: map[uint64]bool{}, spare: func(from peer.ID, round uint64) peer.ID {
		sender := c.roots[slices.IndexFunc(c.roots, func(r *rulesRoot) bool { return r.node.PeerConf.ID == from })]
		others := slices.Clone(c.roots)
		for next := round; next < round+3; next++ {
			leader, err := sender.cm.leaderSelector.GetLeaderForRound(next)
			if err != nil {
				panic(err)
			}
			others = slices.DeleteFunc(others, func(r *rulesRoot) bool { return r.node.PeerConf.ID == leader })
		}
		return others[0].node.PeerConf.ID
	}}
	shard := &certificateShard{c: c, wake: make(chan struct{}, 1), sent: map[*rulesRoot]map[sealedRecord][]rctypes.ShardReference{}}
	c.certificate = shard.certificate
	c.net.setFilter(h.drop)
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Go(func() { shard.run(ctx) })
	t.Cleanup(func() { cancel(); wg.Wait() })
	c.run()

	hide := func(on bool) { h.mu.Lock(); h.on = on; h.mu.Unlock() }
	round := func() uint64 {
		shard.mu.Lock()
		defer shard.mu.Unlock()
		if shard.luc == nil {
			return 0
		}
		return shard.luc.Technical.Round
	}
	progress := func(rounds uint64) {
		t.Helper()
		from := round()
		require.Eventually(t, func() bool { return round() >= from+rounds }, 3*time.Minute, 50*time.Millisecond, "the shard goes on")
	}
	// the restored roots certified the shard before they started; the first timeout gives it its first certificate
	hide(true)
	progress(12)
	hide(false)
	require.True(t, c.commits(1, 5, time.Minute), "every root is back in step before the epoch change")
	require.NoError(t, c.handoff(func() abdrc.HandoffApprovalMsg { return c.plan(nil) }))
	c.all(30*time.Second, "every root is in epoch 2", func(r *rulesRoot) bool { return r.cm.InstalledRootEpoch() == 2 })
	// the epoch stands still at its first commit and again at the next one, so the roots can be asked for the state they have there
	isBehind := func(r *rulesRoot) bool {
		h.mu.Lock()
		defer h.mu.Unlock()
		return r.node.PeerConf.ID == h.epoch2.behind
	}
	stop := func(n int, what string, skip func(*rulesRoot) bool) (commitStop, map[*rulesRoot]heldState) {
		at := func() (stop commitStop, ok bool) {
			h.mu.Lock()
			defer h.mu.Unlock()
			if len(h.epoch2.stops) <= n {
				return stop, false
			}
			return h.epoch2.stops[n], true
		}
		c.all(time.Minute, what, func(r *rulesRoot) bool {
			stop, ok := at()
			if !ok || skip(r) {
				return ok
			}
			epoch, round := r.cm.blockStore().CommittedPosition()
			_, err := r.cm.blockStore().Block(stop.carrier)
			return epoch == 2 && round == stop.round && err == nil
		})
		s, _ := at()
		held := map[*rulesRoot]heldState{}
		for _, r := range c.roots {
			if !skip(r) {
				held[r] = readHeldState(t, r.cm.blockStore(), s)
			}
		}
		h.mu.Lock()
		h.epoch2.over = n + 1
		h.mu.Unlock()
		return s, held
	}
	first, firstHeld := stop(0, "the roots stand at the first commit of epoch 2", func(r *rulesRoot) bool { return h.epoch2.takesOver && isBehind(r) })
	second, secondHeld := stop(1, "every root stands at the second commit of epoch 2", func(*rulesRoot) bool { return false })
	progress(3)
	hide(true)
	progress(12)
	hide(false)
	progress(2)
	c.stop()

	h.mu.Lock()
	defer h.mu.Unlock()
	shard.mu.Lock()
	defer shard.mu.Unlock()
	last := slices.Max(slices.Collect(maps.Keys(h.votes))) // the roots stop in the middle of a round
	judged := 0
	blocks := func(r uint64) map[blockVote]bool {
		out := map[blockVote]bool{}
		for _, v := range h.votes[r] {
			out[v] = true
		}
		return out
	}
	inStep := func(r uint64) bool { return len(h.votes[r]) == len(c.roots) && len(blocks(r)) == 1 }
	for r := range h.votes {
		states := map[blockVote]string{}
		for v := range blocks(r) {
			block := blockVote{parent: v.parent, time: v.time}
			if state, ok := states[block]; ok {
				require.Equal(t, state, v.state, "round %d: every root computes the same state for a block", r)
			}
			states[block] = v.state
		}
		if h.loaded[r] && inStep(r-1) && len(h.seen[r]) == len(c.roots) && !h.expired[r] && !h.expired[r+1] && r+3 < last {
			require.Len(t, h.votes[r], len(c.roots), "round %d: every root accepts the shard's request or timeout", r)
			judged++
		}
	}
	require.Greater(t, judged, 8)

	// every record names the leader of its round by the fixed order, counted from the one start the shard has: the root epoch changes neither
	confs, err := c.roots[0].orch.ShardConfigs(1)
	require.NoError(t, err)
	conf := confs[types.PartitionShardID{PartitionID: 8, ShardID: types.ShardID{}.Key()}]
	ids, err := storage.IndependentEVMIdentities(conf)
	require.NoError(t, err)
	require.Len(t, ids, 4)
	leaders := map[uint64]map[string]bool{1: {}, 2: {}}
	for i, r := range c.roots {
		for record := range shard.sent[r] {
			var body struct {
				_  struct{} `cbor:",toarray"`
				IR *types.InputRecord
				TR certification.TechnicalRecord
			}
			require.NoError(t, types.Cbor.Unmarshal([]byte(record.bytes), &body))
			require.Equal(t, identityfix.OrderLeader(conf, ids, 1, body.TR.Round), body.TR.Leader, "root %d, shard round %d", i, body.TR.Round)
			leaders[record.epoch][body.TR.Leader] = true
		}
	}
	require.Len(t, leaders[1], 4, "premise: the leaders rotate in epoch 1")
	require.Len(t, leaders[2], 4, "premise: and in epoch 2")

	early, records, successor := 0, 0, 0
	// The first block of epoch 2 certifies the shard's last record of epoch 1 again, unchanged, and no other. A root that fell behind and
	// took over the others' state never hands out the records it skipped, so the certificates of all roots are taken together: some root
	// committed each of them itself.
	var closing, opening string               // the newest record of epoch 1, the first one of epoch 2
	var closed, opened rctypes.ShardReference // and their seals
	epochs := map[string]map[uint64]bool{}
	for _, r := range c.roots {
		for record, seals := range shard.sent[r] {
			if epochs[record.bytes] == nil {
				epochs[record.bytes] = map[uint64]bool{}
			}
			epochs[record.bytes][record.epoch] = true
			for _, seal := range seals {
				switch {
				case record.epoch == 1 && seal.Round > closed.Round:
					closing, closed = record.bytes, seal
				case record.epoch == 2 && (opened.Round == 0 || seal.Round < opened.Round):
					opening, opened = record.bytes, seal
				}
			}
		}
	}
	require.NotZero(t, closed.Round)
	require.Equal(t, closing, opening, "round %d certifies the record of round %d again", opened.Round, closed.Round)
	// Every root that has the first commit has the same one. The shard has its old record, order and reference there, changed by the
	// epoch's first block alone, and the block that shows the commit judges the shard against its seal.
	if h.epoch2.takesOver {
		require.Len(t, firstHeld, len(c.roots)-1)
	} else {
		require.Len(t, firstHeld, len(c.roots), "the root that was behind is there too")
	}
	if silentFirstLeader {
		require.True(t, h.expired[h.epoch2.opened], "premise: the epoch's first round timed out")
		require.Empty(t, h.votes[h.epoch2.opened], "premise: and nobody voted in it")
		require.Greater(t, first.round, h.epoch2.opened)
	}
	var state string
	for i, r := range c.roots {
		seals := shard.sent[r][sealedRecord{closing, 2}]
		held, ok := firstHeld[r]
		if !ok {
			require.Empty(t, seals, "root %d took the certificate over and does not hand it out by itself", i)
			continue
		}
		require.Equal(t, rctypes.ShardReference{Round: first.round, Time: held.time, Epoch: 2}, opened, "the first certificate of epoch 2 is the first commit's")
		if state == "" {
			state = held.state
		}
		old := closed // a later block commits the first one with it if a round between them timed out
		old.Own, old.Inherited = held.opens, !held.opens
		require.Equal(t, heldState{time: opened.Time, opens: held.opens, state: state, assignmentStart: 1, record: closing, reference: old, next: opened},
			held, "root %d", i)
		if len(seals) == 0 && r.node.PeerConf.ID == h.epoch2.behind {
			continue // the commit was part of what it caught up with, and it does not hand that out by itself
		}
		require.Equal(t, []rctypes.ShardReference{opened}, seals, "root %d certifies the record once in epoch 2", i)
	}
	// At the next commit all of them hold the same block with the same order, and the seal of the first commit as the reference, whichever
	// way the root that was behind has caught up.
	if h.epoch2.takesOver {
		require.True(t, h.epoch2.sent[second.round], "premise: a root took over the state of the second commit")
		require.Equal(t, second.round, slices.Min(slices.Collect(maps.Keys(h.epoch2.sent))), "premise: and got no earlier one")
	} else {
		// it can only execute a state that ends at the epoch's first block; if a round after that block timed out, the first commit is a later
		// one and is taken over
		t.Logf("the root that was behind executed the first commit itself: %t", slices.Collect(maps.Values(firstHeld))[0].opens)
	}
	require.Len(t, secondHeld, len(c.roots))
	for i, r := range c.roots {
		held := secondHeld[r]
		require.Equal(t, secondHeld[c.roots[0]], held, "root %d", i)
		require.EqualValues(t, 1, held.assignmentStart)
		held.reference.Own = false // the block may certify the next record
		require.Equal(t, opened, held.reference, "root %d", i)
	}
	again := 0
	for _, in := range epochs {
		if in[1] && in[2] {
			again++
		}
	}
	require.Equal(t, 1, again, "only the last record of epoch 1 is certified again in epoch 2")
	for record := range shard.sent[c.roots[0]] {
		// a root that had a hidden certificate hands the record out with that commit's seal, and again when it commits it with the others; if
		// it takes over their state instead, it holds the common certificate and does not send it by itself
		var final rctypes.ShardReference
		var first []rctypes.ShardReference
		sent := 0
		for i, r := range c.roots {
			got := shard.sent[r][record]
			if len(got) > 0 {
				sent++
			}
			for n, seal := range got {
				if h.hidden[seal.Round+1] == r.node.PeerConf.ID {
					require.Zero(t, n, "root %d", i)
					first = append(first, seal)
					continue
				}
				require.Equal(t, len(got)-1, n, "root %d hands the record out once", i)
				if final == (rctypes.ShardReference{}) {
					final = seal
				}
				require.Equal(t, final, seal, "root %d: one round and time for a record", i)
			}
		}
		if sent < len(c.roots) || final == (rctypes.ShardReference{}) {
			continue // replaced, or the run ended before the last root committed it
		}
		records++
		if final.Epoch == 2 {
			successor++
		}
		for _, seal := range first {
			require.LessOrEqual(t, seal.Round, final.Round)
			if seal.Round < final.Round {
				early++
			}
		}
	}
	t.Logf("first proposal of epoch 2: round %d; first commit: round %d, the epoch's first block: %t; the next: round %d", h.epoch2.opened, first.round, slices.Collect(maps.Values(firstHeld))[0].opens, second.round)
	t.Logf("%d records, %d in the successor epoch, %d certified early, %d hidden certificates, %d judged rounds", records, successor, early, len(h.hidden), judged)
	require.Greater(t, records, 20)
	require.Greater(t, successor, 8)
	require.Greater(t, early, 1, "premise: some commit happened with a certificate only one root had")
}
