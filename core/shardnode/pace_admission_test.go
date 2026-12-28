package shardnode

import (
	"context"
	"crypto"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-go-base/types"
)

// blockBoard gives a published block to every node that waits for it.
type blockBoard struct {
	mu     sync.Mutex
	blocks map[uint64]Block
	posted chan struct{} // closed at the next Publish
}

func (b *blockBoard) Publish(_ context.Context, round uint64, block Block) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.blocks[round] = block
	close(b.posted)
	b.posted = make(chan struct{})
	return nil
}

func (b *blockBoard) Await(ctx context.Context, round uint64, _ string) (Block, error) {
	for {
		b.mu.Lock()
		block, ok := b.blocks[round]
		posted := b.posted
		b.mu.Unlock()
		if ok {
			return block, nil
		}
		select {
		case <-posted:
		case <-ctx.Done():
			return Block{}, ctx.Err()
		}
	}
}

type certificate struct {
	uc *types.UnicityCertificate
	tr *certification.TechnicalRecord
}

type pacedNode struct {
	*recordNode
	inbox  chan certificate
	newest supersession
	gaveUp []time.Time // ends of the waits for a silent leader
	lost   []error     // any other failure
}

func (n *pacedNode) run(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case c := <-n.inbox:
			err := n.round.HandleCertificate(ctx, c.uc, c.tr)
			switch {
			case ctx.Err() != nil:
				return
			case errors.Is(err, context.DeadlineExceeded):
				n.gaveUp = append(n.gaveUp, time.Now())
			case err != nil:
				n.lost = append(n.lost, err)
			}
		}
	}
}

// pacedNetwork is five validators that run the real round, and the shard's part of the roots: the real verifier judges their requests and the
// real generator finds the timeouts, both by the record of the roots. Blocks travel without delay. A certificate reaches the shard two root
// rounds after the block that made it.
type pacedNetwork struct {
	t        *testing.T
	nodes    map[string]*pacedNode
	order    []string
	absent   string // gets no certificate
	board    *blockBoard
	votes    timedCertificationSubmitter
	verifier *consensus.IRChangeReqVerifier
	timeouts *consensus.PartitionTimeoutGenerator

	record      certification.Pace // of the roots
	shard       *storage.ShardInfo
	rootRound   uint64
	last        time.Time // the last root block
	lastSeconds uint64
	collected   []*certification.BlockCertificationRequest

	blocks    uint64 // certified
	delivered map[uint64]time.Time
	signed    map[uint64]time.Time // the first signature on a child of the block
	voters    map[uint64][]string  // of a child of the block
	repeats   []time.Time          // when the repeat certificates arrive
}

type noCommittedState struct{}

func (noCommittedState) ShardInfo(types.PartitionID, types.ShardID) *storage.ShardInfo { return nil }

func newPacedNetwork(t *testing.T, ctx context.Context, record certification.Pace, source PaceSource) *pacedNetwork {
	n := &pacedNetwork{t: t, nodes: map[string]*pacedNode{}, order: []string{"a", "b", "c", "d", "e"}, record: record,
		board: &blockBoard{blocks: map[uint64]Block{}, posted: make(chan struct{})}, votes: make(timedCertificationSubmitter, 64),
		delivered: map[uint64]time.Time{}, signed: map[uint64]time.Time{}, voters: map[uint64][]string{}, last: time.Now(), rootRound: 1}
	conf := &types.PartitionDescriptionRecord{Version: 1, NetworkID: 5, PartitionID: authPartitionID, PartitionTypeID: storage.EVMPartitionTypeID,
		TypeIDLen: 8, UnitIDLen: 256, T2Timeout: record.T2, EpochStart: 1}
	var seats []assignment.Identity
	for i, id := range n.order {
		node := &pacedNode{recordNode: newRecordNode(t, id, newSeqExecutor(), n.board, source), inbox: make(chan certificate, 16)}
		node.round.submitter = n.votes
		node.round.SetSupersessionWatch(node.newest.register)
		node.round.watchNewer = node.newest.registerNewer
		verifier, err := node.round.signer.Verifier()
		require.NoError(t, err)
		key, err := verifier.MarshalPublicKey()
		require.NoError(t, err)
		conf.Validators = append(conf.Validators, &types.NodeInfo{NodeID: id, SigKey: key, Stake: 1})
		seats = append(seats, assignment.Identity{StakingID: binary.BigEndian.AppendUint64(make([]byte, 24), uint64(i)+1), EVMNodeID: id, EVMKey: key, Weight: 1}) // #nosec G115 -- small
		n.nodes[id] = node
		go node.run(ctx)
	}
	params := consensus.NewConsensusParams()
	var err error
	n.verifier, err = consensus.NewIRChangeReqVerifier(params, noCommittedState{})
	require.NoError(t, err)
	n.timeouts, err = consensus.NewT2TimeoutGenerator(params)
	require.NoError(t, err)
	n.shard, err = storage.NewShardInfo(conf, crypto.SHA256, seats)
	require.NoError(t, err)
	n.lastSeconds = uint64(n.last.Unix()) // #nosec G115 -- positive
	n.shard.Reference = rctypes.ShardReference{Round: n.rootRound, Time: n.lastSeconds}
	return n
}

// rootBlock lets one root round pass and judges the shard in its block. early: a shard waits, so the round may end after the early end.
func (n *pacedNetwork) rootBlock(early bool, judge bool) *types.InputRecord {
	ends := time.NewTimer(time.Until(n.last.Add(n.record.RootRound)))
	defer ends.Stop()
	soon := time.NewTimer(time.Until(n.last.Add(n.record.EarlyEnd)))
	defer soon.Stop()
	for waiting := true; waiting; {
		var over <-chan time.Time
		if early || len(n.collected) > len(n.order)/2 {
			over = soon.C
		}
		select {
		case <-ends.C:
			waiting = false
		case <-over:
			waiting = false
		case vote := <-n.votes:
			n.collect(vote)
		}
	}
	synctest.Wait()
	for len(n.votes) > 0 { // those of this moment
		n.collect(<-n.votes)
	}
	parentSeconds := n.lastSeconds
	n.last, n.rootRound = time.Now(), n.rootRound+1
	n.lastSeconds = uint64(n.last.Unix()) // #nosec G115 -- positive
	if !judge {
		return nil
	}
	parent := n.shard.WithTiming(&n.record)
	change := &rctypes.IRChangeReq{Partition: n.shard.PartitionID, CertReason: rctypes.Quorum, Requests: n.collected}
	if input, err := n.verifier.VerifyIRChangeReq(n.rootRound, parent, change); err == nil {
		return input
	}
	late, err := n.timeouts.GetT2Timeouts(n.rootRound, storage.NewRequestParents([]byte{1}, parentSeconds, parent))
	require.NoError(n.t, err)
	if len(late) == 0 {
		return nil
	}
	input, err := n.verifier.VerifyIRChangeReq(n.rootRound, parent, &rctypes.IRChangeReq{Partition: n.shard.PartitionID, CertReason: rctypes.T2Timeout})
	require.NoError(n.t, err, "the roots accept the timeout that their leader proposes")
	return input
}

func (n *pacedNetwork) collect(vote timedCertificationVote) {
	if vote.req.InputRecord.RoundNumber != n.shard.TR.Round {
		return
	}
	if len(n.collected) == 0 {
		n.signed[n.blocks] = vote.at
	}
	n.collected = append(n.collected, vote.req)
	n.voters[n.blocks] = append(n.voters[n.blocks], vote.req.NodeID)
}

// certify hands out the certificate for input, which orders the round of leader. A silent leader does not get it.
func (n *pacedNetwork) certify(input *types.InputRecord, leader string, silent bool) {
	round, seconds := n.rootRound, n.lastSeconds
	repeat := n.blocks > 0 && string(input.Hash) == string(n.shard.RootHash)
	if len(input.BlockHash) > 0 && !repeat {
		n.blocks++
	}
	n.shard.IR, n.shard.RootHash, n.collected = input, input.Hash, nil
	n.shard.TR.Round++
	n.shard.TR.Leader = leader
	n.shard.Reference = rctypes.ShardReference{Round: round, Time: seconds}
	n.rootBlock(true, false)
	n.rootBlock(true, false)
	if repeat {
		n.repeats = append(n.repeats, time.Now())
	} else {
		n.delivered[n.blocks] = time.Now()
	}
	raw, err := input.Bytes()
	require.NoError(n.t, err)
	for id, node := range n.nodes {
		if id == n.absent || silent && id == leader {
			continue
		}
		if id == leader {
			node.exec.addEntries([]byte{byte(n.shard.TR.Round)})
		}
		node.newest.observe(&certificationAuthorization{inputRecord: string(raw), rootRound: round})
		node.inbox <- certificate{
			uc: &types.UnicityCertificate{Version: 1, InputRecord: input, UnicitySeal: &types.UnicitySeal{Version: 1, RootChainRoundNumber: round, Timestamp: seconds}},
			tr: &certification.TechnicalRecord{Round: n.shard.TR.Round, Leader: leader, StatHash: []byte{1}, FeeHash: []byte{1}},
		}
	}
}

func (n *pacedNetwork) next() *types.InputRecord {
	for {
		if input := n.rootBlock(false, true); input != nil {
			return input
		}
	}
}

// fetch gives a node that was away the blocks it missed, as the archive of its peers does.
func (n *pacedNetwork) fetch(id string) {
	exec := n.nodes[id].exec
	exec.mu.Lock()
	defer exec.mu.Unlock()
	n.board.mu.Lock()
	defer n.board.mu.Unlock()
	for _, block := range n.board.blocks {
		exec.blocks[string(block.Hash)] = block
	}
}

// boundSteps are the steps at the bounds, from 800/500/10,000/18,000 ms where no other values are given.
var boundSteps = []struct{ from, to [4]uint64 }{
	{to: [4]uint64{800, 500, 10_000, 16_000}},
	{to: [4]uint64{800, 500, 4_000, 18_000}},
	{to: [4]uint64{800, 500, 12_000, 18_000}},
	{to: [4]uint64{800, 500, 10_000, 30_000}}, // then the interval
	{from: [4]uint64{800, 500, 10_000, 30_000}, to: [4]uint64{800, 500, 24_000, 30_000}},
	{to: [4]uint64{800, 100, 10_000, 18_000}},
	{to: [4]uint64{800, 800, 10_000, 18_000}},
	{to: [4]uint64{500, 500, 10_000, 18_000}},
	{to: [4]uint64{1_499, 500, 10_000, 18_000}},
	{to: [4]uint64{250, 250, 10_000, 18_000}},
	{to: [4]uint64{800, 500, 4_000, 16_000}}, // the five steps to blocks of 1 s
	{from: [4]uint64{800, 500, 4_000, 16_000}, to: [4]uint64{800, 500, 2_000, 10_000}},
	{from: [4]uint64{800, 500, 2_000, 10_000}, to: [4]uint64{800, 500, 1_000, 8_000}},
	{from: [4]uint64{800, 500, 1_000, 8_000}, to: [4]uint64{800, 500, 1_000, 6_000}},
	{from: [4]uint64{800, 500, 1_000, 6_000}, to: [4]uint64{800, 500, 1_000, 5_000}},
}

// Each step runs with the roots switching first and with the shard switching first, back as well, and with the root seconds at several phases.
// Between the two switches, and after them, leaders are silent, also in two blocks in a row. The roots then give a repeat certificate to the
// next leader, after every waiting validator has given up. They time out nothing else. One validator is away while both sides switch, gets the
// missed blocks and leads the next one.
func TestRootsAdmitTheShardWhileTheySwitch(t *testing.T) {
	for _, step := range boundSteps {
		if step.from == ([4]uint64{}) {
			step.from = [4]uint64{800, 500, 10_000, 18_000}
		}
		from, to := paceOf(t, step.from[0], step.from[1], step.from[2], step.from[3]), paceOf(t, step.to[0], step.to[1], step.to[2], step.to[3])
		for _, way := range [][2]certification.Pace{{from, to}, {to, from}} {
			require.NoError(t, way[0].Check())
			require.NoError(t, way[0].CheckStep(way[1]))
			for _, rootsFirst := range []bool{true, false} {
				t.Run(fmt.Sprintf("%v to %v, roots first %t", way[0].Millis(), way[1].Millis(), rootsFirst), func(t *testing.T) {
					for _, phase := range []time.Duration{0, 400 * time.Millisecond, 999 * time.Millisecond} {
						synctest.Test(t, func(t *testing.T) { runSwitch(t, way[0], way[1], rootsFirst, phase) })
					}
				})
			}
		}
	}
}

func runSwitch(t *testing.T, before, after certification.Pace, rootsFirst bool, phase time.Duration) {
	const away = "e"
	silent := []uint64{3, 4, 6, 7} // the first leader after these blocks
	rootSwitch, shardSwitch, returns := uint64(2), uint64(5), uint64(8)
	if !rootsFirst {
		rootSwitch, shardSwitch = shardSwitch, rootSwitch
	}
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	time.Sleep(phase)
	chain := &recordChain{pace: map[uint64]certification.Pace{0: before, shardSwitch: after}}
	n := newPacedNetwork(t, ctx, before, chain.read)
	n.absent = away
	n.certify(&types.InputRecord{Version: 1}, "a", false)
	for turn := 1; n.blocks < 10; turn++ {
		require.Less(t, turn, 30, "no progress after %d blocks", n.blocks)
		known := n.blocks
		input := n.next()
		repeat := known > 0 && string(input.Hash) == string(n.shard.RootHash)
		parent := known
		if !repeat {
			parent++
		}
		if parent == returns && !repeat {
			n.fetch(away)
			n.absent = ""
		}
		leader := n.order[turn%4]
		if parent == returns {
			leader = away
		}
		quiet := !repeat && slices.Contains(silent, parent)
		n.certify(input, leader, quiet)
		if n.blocks == rootSwitch {
			n.record = after
		}
	}
	stop()
	synctest.Wait()

	require.Len(t, n.repeats, len(silent), "a repeat certificate for each silent leader and no other")
	for id, node := range n.nodes {
		require.Empty(t, node.lost, id)
		require.Equal(t, after, node.round.pace, id)
	}
	for i, at := range n.repeats {
		waited := 0
		for _, node := range n.nodes {
			for _, end := range node.gaveUp {
				if end.Before(at) && (i == 0 || end.After(n.repeats[i-1])) {
					waited++
				}
			}
		}
		require.Equal(t, 3, waited, "repeat %d: the three others had given up before", i)
	}
	for block, at := range n.signed {
		pace := before
		if block >= shardSwitch {
			pace = after
		}
		require.GreaterOrEqual(t, at.Sub(n.delivered[block]), signingWaitOf(t, pace), "block %d", block)
	}
	require.Equal(t, n.nodes["a"].exec.head, n.nodes[away].exec.head, "the returned validator follows the chain")
	require.Contains(t, n.voters[returns], away, "and signed the first block after its return")
}
