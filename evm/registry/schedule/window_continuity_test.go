package vrschedule

import (
	"bytes"
	"context"
	"crypto"
	"math/big"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/continuity/quality"
	"github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/core/handoff/assignment"
	handoffmodel "github.com/unicitynetwork/bft-core/core/handoff/model"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootrecords"
	"github.com/unicitynetwork/bft-core/internal/testutils/vrhandofffix"
	"github.com/unicitynetwork/bft-go-base/types"
	"github.com/unicitynetwork/bft-go-base/types/hex"
)

// orderedBlock is a block of the chain with what the root that built it computed.
type orderedBlock struct {
	data  *rctypes.BlockData
	input *types.InputRecord // what the block certifies for the EVM shard, if anything
	built *storage.ExecutedBlock
	state []byte // the state that a root answers with after this block
}

// installation is what a root needs of a committed handoff to start the next epoch.
type installation struct {
	head            *abdrc.CommittedBlock
	handoff         handoffmodel.VerifiedHandoff
	genesis         handoffstate.EpochGenesis
	body, candidate []byte
	log             storage.RecordStore // of the root that built the chain
}

// Records serves the record log to a root that has missed records.
func (i *installation) Records(_ context.Context, from uint64, limit int) ([]rootrecords.Record, error) {
	return i.log.Records(from, limit)
}

// silentChain is a chain in which one member neither votes nor proposes nor builds EVM blocks. Its root rounds time out.
type silentChain struct {
	*registryExecutorFixture
	leaders governedLeaders
	silent  assignment.Identity
	head    *storage.ExecutedBlock
	parents map[uint64]*storage.ExecutedBlock
	blocks  []orderedBlock
}

// anchored tells whether b is the anchor of an epoch, before the commit of the first block.
func anchored(b *storage.ExecutedBlock) bool {
	return b.BlockData.Anchor != nil && b.GetRound() == b.BlockData.Anchor.Slot
}

// quorum is the certificate of b by all but the silent member. It commits the parent if the two rounds are consecutive.
func (c *silentChain) quorum(t *testing.T, b *storage.ExecutedBlock) *rctypes.QuorumCert {
	t.Helper()
	parent := c.parents[b.GetRound()]
	vote := &rctypes.RoundInfo{Version: 1, RoundNumber: b.GetRound(), ParentRoundNumber: b.GetParentRound(), Epoch: b.BlockData.Epoch,
		Timestamp: b.BlockData.Timestamp, CurrentRootHash: b.RootHash}
	hash, err := vote.Hash(crypto.SHA256)
	require.NoError(t, err)
	seal := &types.UnicitySeal{Version: 1, PreviousHash: hash}
	if parent != nil && b.GetRound() == parent.GetRound()+1 {
		seal.NetworkID, seal.RootChainRoundNumber, seal.Epoch = vrhandofffix.Network, parent.GetRound(), parent.BlockData.Epoch
		seal.Timestamp, seal.Hash = parent.BlockData.Timestamp, parent.RootHash
	}
	message, err := seal.SigBytes()
	require.NoError(t, err)
	qc := &rctypes.QuorumCert{VoteInfo: vote, LedgerCommitInfo: seal, Signatures: map[string]hex.Bytes{}}
	for _, id := range c.K {
		if id.RootNodeID != c.silent.RootNodeID {
			qc.Signatures[id.RootNodeID], err = c.ByStaking(id.StakingID).RK.Signer.SignBytes(message)
			require.NoError(t, err)
		}
	}
	return qc
}

// settled tells whether the last certification of the EVM shard is committed.
func (c *silentChain) settled(t *testing.T) bool {
	t.Helper()
	committed, err := c.store.Block(c.store.CommittedRound())
	require.NoError(t, err)
	last, now := committed.ShardState.States[c.shard].TR, c.head.ShardState.States[c.shard].TR
	return !anchored(committed) && last.Epoch == now.Epoch && last.Round == now.Round
}

// add extends the chain by the next block, which carries records. The EVM shard certifies as soon as its last certificate is committed.
func (c *silentChain) add(t *testing.T, records func(round uint64) [][]byte) *storage.ExecutedBlock {
	t.Helper()
	parent := c.head
	si := parent.ShardState.States[c.shard]
	t2, _ := si.T2()
	seconds, due := uint64(1), true
	if si.TR.Leader == c.silent.EVMNodeID {
		seconds, due = 6, time.Duration(parent.BlockData.Timestamp-si.Reference.Time)*time.Second >= t2 // #nosec G115 -- small
	}
	if parent.ShardState.Control.Phase == "committed" { // the epoch has ended
		seconds, due = 0, false
	}
	b := vrhandofffix.Child(parent, parent.BlockData.Timestamp+seconds, nil)
	for c.leaders.leader(parent.ShardState.Leader, b.Round) == c.silent.RootNodeID {
		b.Round++
	}
	b.Author = c.leaders.leader(parent.ShardState.Leader, b.Round)
	if records != nil {
		b.Payload.HandoffRecords = records(b.Round)
	}
	b.Qc = c.quorum(t, parent)
	next := orderedBlock{data: b}
	_, err := c.store.ProcessQc(b.Qc)
	require.NoError(t, err)
	if due && records == nil && c.settled(t) {
		next.input = c.certify(t, si, b)
	}
	c.append(t, next)
	return c.head
}

// certify lets b certify the EVM shard: a block of its leader, or the timeout of the silent one.
func (c *silentChain) certify(t *testing.T, si *storage.ShardInfo, b *rctypes.BlockData) *types.InputRecord {
	t.Helper()
	request := &rctypes.IRChangeReq{Partition: c.shard.PartitionID, CertReason: rctypes.T2Timeout}
	b.Payload.Requests = []*rctypes.IRChangeReq{request}
	if si.TR.Leader == c.silent.EVMNodeID {
		return si.IR.NewRepeatIR()
	}
	input := *si.IR
	input.Epoch, input.RoundNumber, input.PreviousHash = si.TR.Epoch, si.TR.Round, si.IR.Hash
	if c.provable(si) || b.Epoch > 1 {
		input.Hash, input.BlockHash = bytes.Repeat([]byte{byte(si.TR.Round)}, 32), bytes.Repeat([]byte{0x52}, 32)
	} else {
		root := c.world.Root()
		input.Hash, input.BlockHash = root[:], bytes.Clone(c.Src.EVMBlockHash)
	}
	signer := c.K[slices.IndexFunc(c.K, func(id assignment.Identity) bool { return id.EVMNodeID != c.silent.EVMNodeID })]
	sent := &certification.BlockCertificationRequest{PartitionID: c.shard.PartitionID, NodeID: signer.EVMNodeID, InputRecord: &input}
	require.NoError(t, sent.Sign(c.ByStaking(signer.StakingID).EK.Signer))
	request.CertReason, request.Requests = rctypes.Quorum, []*certification.BlockCertificationRequest{sent}
	return &input
}

// provable tells whether the last certified EVM state is the one that the fixture proves the registry's result in. Every second one is.
func (c *silentChain) provable(si *storage.ShardInfo) bool {
	root := c.world.Root()
	return bytes.Equal(si.IR.Hash, root[:])
}

func (c *silentChain) append(t *testing.T, next orderedBlock) {
	t.Helper()
	_, err := c.store.Add(next.data, certified{next.input})
	require.NoError(t, err)
	next.built, err = c.store.Block(next.data.Round)
	require.NoError(t, err)
	state, err := c.store.GetState()
	require.NoError(t, err)
	next.state, err = types.Cbor.Marshal(state)
	require.NoError(t, err)
	c.parents[next.data.Round], c.head = c.head, next.built
	c.blocks = append(c.blocks, next)
}

// handOver orders the registry's result, commits it, and starts the next epoch with a block in the round after the first one.
func (c *silentChain) handOver(t *testing.T) (*installation, handoffstate.OrderedHandoffRecord) {
	t.Helper()
	idle := func(uint64) [][]byte { return nil }
	for !c.settled(t) {
		c.add(t, idle)
	}
	c.parent = c.head
	plan, witness := c.planned(t)
	h := c.add(t, func(round uint64) [][]byte {
		step := c.step(t, plan, c.parent, round, witness)
		require.Len(t, step.Records, 2, step.Reason)
		return step.Records
	})
	require.Equal(t, "committed", h.ShardState.Control.Phase)
	for c.store.CommittedRound() < h.GetRound() {
		c.add(t, nil)
	}
	head, _, record, err := c.store.HandoffCheckpoint()
	require.NoError(t, err)
	require.Equal(t, h.GetRound(), head.Block.Round)
	in := &installation{head: head, body: plan.Body.Encode()}
	control := h.ShardState.Control.Digest()
	_, in.genesis, err = q3format.SuccessorProjection(plan.Body, record, h.RootHash, control)
	require.NoError(t, err)
	in.handoff = handoffmodel.VerifiedHandoff{RecordID: record.ID(), Record: record, Root: h.RootHash, ControlDigest: control, OrderRound: record.OrderedRound,
		CommitSealRound: h.GetRound(), Epoch: record.Epoch}
	in.candidate, err = c.store.HandoffCandidate(record.NextBodyID)
	require.NoError(t, err)
	var ok bool
	in.log, ok = c.store.GetDB().(storage.RecordStore)
	require.True(t, ok)

	anchor := c.install(t, in)
	first := &rctypes.BlockData{Version: rctypes.VersionHandoff, Epoch: anchor.Epoch, Round: record.ActivationRound + 1, Timestamp: h.BlockData.Timestamp + 60, Anchor: anchor}
	ring, err := rctypes.NewLeaderState(anchor.GenesisID, anchor.Epoch, record.ActivationRound, uint64(len(c.K)), record.ActivationRound)
	require.NoError(t, err)
	first.Author = c.leaders.leader(ring, first.Round)
	require.NotEqual(t, c.silent.RootNodeID, first.Author)
	closure := c.closure(t, record)
	closure.OrderingRound = first.Round
	first.Payload = &rctypes.Payload{Version: rctypes.VersionHandoff, PosControls: []rctypes.PosControl{closure}}
	c.append(t, orderedBlock{data: first})
	delete(c.parents, first.Round) // the anchor cannot be committed
	return in, record
}

// install starts the next epoch in the stores of the root.
func (f *registryExecutorFixture) install(t *testing.T, in *installation) *rctypes.EpochAnchor {
	t.Helper()
	anchor, err := f.store.InstallEpochAnchor(in.head, in.handoff, in.genesis)
	require.NoError(t, err)
	return anchor
}

// follow executes a block of the chain and requires the same state as at the root that built it.
func (f *registryExecutorFixture) follow(t *testing.T, b orderedBlock) {
	t.Helper()
	if b.data.Qc != nil {
		_, err := f.store.ProcessQc(b.data.Qc)
		require.NoError(t, err)
	}
	_, err := f.store.Add(b.data, certified{b.input})
	require.NoError(t, err)
	f.sameAs(t, b)
}

func (f *registryExecutorFixture) sameAs(t *testing.T, b orderedBlock) {
	t.Helper()
	got, err := f.store.Block(b.data.Round)
	require.NoError(t, err)
	require.Equal(t, b.built.RootHash, got.RootHash, "round %d", b.data.Round)
	require.Equal(t, b.built.ShardState.Leader, got.ShardState.Leader, "the windows in round %d", b.data.Round)
	want, have := b.built.ShardState.States[f.shard], got.ShardState.States[f.shard]
	require.Equal(t, want.Stat, have.Stat)
	require.Equal(t, want.PrevEpochStat, have.PrevEpochStat)
	require.Equal(t, want.TR, have.TR)
}

// restart opens the stores of the root again, as after a crash.
func (f *registryExecutorFixture) restart(t *testing.T, leaders governedLeaders) {
	t.Helper()
	f.resume(t, f.Open(f.root), leaders)
}

// resume goes on with store in place of the present one. The witness of the closure comes from a peer again.
func (f *registryExecutorFixture) resume(t *testing.T, store *storage.BlockStore, leaders governedLeaders) {
	t.Helper()
	authority := f.store.PosServices().Authority
	f.serve(store)
	store.PosServices().Authority = authority
	require.NoError(t, store.OfferWitness([]byte("bundle")))
	store.SetLeaderInputs(leaders)
	require.NoError(t, store.ValidateQualityReplay())
}

// joining is a root that has executed no block of the chain and starts its next epoch from the checkpoint of the handoff.
func (c *silentChain) joining(t *testing.T, in *installation, record handoffstate.OrderedHandoffRecord) *registryExecutorFixture {
	t.Helper()
	fixture := *c.Fixture
	r := newRegistryRoot(t, &fixture, c.world, c.pins, c.registryExecutorFixture.head)
	r.store.SetLeaderInputs(c.leaders)
	r.store.SetRecordFetcher(in)
	require.NoError(t, r.store.RetainHandoffArtifacts(record.NextBodyID, in.body, in.candidate))
	r.install(t, in)
	r.closure(t, record)
	return r
}

// transfer installs the state that another root answers with, as a root does that has fallen behind.
func (f *registryExecutorFixture) transfer(t *testing.T, leaders governedLeaders, raw []byte, blocks []orderedBlock) {
	t.Helper()
	var state abdrc.StateMsg
	require.NoError(t, types.Cbor.Unmarshal(raw, &state))
	var store *storage.BlockStore
	var err error
	if state.CommittedHead.Anchor != nil {
		store, err = f.store.NewFromAnchorState(state.CommittedHead)
	} else {
		require.NoError(t, f.store.EnsureRecordPrefix(context.Background(), state.CommittedHead))
		store, err = f.store.RecoverFromStateAt(state.CommittedHead, f.store.CommittedRound())
	}
	require.NoError(t, err)
	f.resume(t, store, leaders)
	for _, b := range state.Pending {
		i := slices.IndexFunc(blocks, func(o orderedBlock) bool { return o.data.Round == b.Round })
		if b.Qc != nil {
			_, err := store.ProcessQc(b.Qc)
			require.NoError(t, err)
		}
		_, err := store.AddReplay(b, certified{blocks[i].input}, nil, nil)
		require.NoError(t, err)
		f.sameAs(t, blocks[i])
	}
}

// The windows go on over the epoch that a timing record starts. A root that restarts after every block, one that starts from the checkpoint of the
// handoff, and those that take over a state at any later block compute the same windows and summaries as one that never stopped. One member is
// silent: the EVM shard passes it over on both sides of the change, and the first round of the new epoch times out.
func TestWindowsAfterRestartCheckpointAndTransfer(t *testing.T) {
	payload, record := contractTiming(t)
	f, leaders := governedTiming(t, "8s", payload)
	c := &silentChain{registryExecutorFixture: f, leaders: leaders, silent: f.K[0], head: f.parent, parents: map[uint64]*storage.ExecutedBlock{}}
	fixture := *f.Fixture
	restarted := newRegistryRoot(t, &fixture, f.world, f.pins, f.head)
	restarted.store.SetLeaderInputs(leaders)

	passedOver := func(b *storage.ExecutedBlock) bool {
		state, err := quality.DecodeState(b.ShardState.Leader.Service, quality.TestProfile, b.BlockData.Epoch, windowAssignment(t, f.K))
		require.NoError(t, err)
		return state.PassedOver(new(big.Int).SetBytes(c.silent.StakingID).Uint64())
	}
	summary := func(b *storage.ExecutedBlock) quality.Summary {
		s, err := quality.DecodeSummary(b.ShardState.States[f.shard].Stat.Summary)
		require.NoError(t, err)
		return s
	}
	for n := 0; !passedOver(c.head) || !c.provable(c.head.ShardState.States[f.shard]); n++ {
		require.Less(t, n, 60, "the silent member is never passed over")
		c.add(t, nil)
	}
	in, handoff := c.handOver(t)
	closing := len(c.blocks) - 2
	first := c.blocks[len(c.blocks)-1]
	require.Equal(t, handoff.ActivationRound+1, first.data.Round)

	// the first summary is the last one of the closing epoch
	old, carried := summary(c.blocks[closing].built), summary(first.built)
	require.NotZero(t, carried.Samples)
	require.Equal(t, old.ObservationRound, carried.ObservationRound)
	require.Equal(t, old.Rows, carried.Rows)

	after := 0
	for ; !passedOver(c.head) || after < 24; after++ {
		require.Less(t, after, 80, "the silent member is not passed over after the change")
		c.add(t, nil)
	}
	pace, err := storage.PaceAt(f.Orchestration, c.head.ShardState.Control)
	require.NoError(t, err)
	require.Equal(t, record, pace)
	require.NotEqual(t, carried, summary(c.head))

	t.Run("restart after every block", func(t *testing.T) {
		for i, b := range c.blocks {
			if b.data.Anchor != nil {
				restarted.install(t, in)
				restarted.closure(t, handoff)
				restarted.restart(t, leaders)
			}
			restarted.follow(t, b)
			restarted.restart(t, leaders)
			restarted.sameAs(t, c.blocks[i])
		}
	})
	next := c.blocks[closing+1:]
	t.Run("start from the checkpoint", func(t *testing.T) {
		r := c.joining(t, in, handoff)
		for _, b := range next {
			r.follow(t, b)
		}
	})
	t.Run("state transfer at every block", func(t *testing.T) {
		for i := range next {
			r := c.joining(t, in, handoff)
			r.transfer(t, leaders, next[i].state, next)
			for _, b := range next[i+1:] {
				r.follow(t, b)
			}
		}
	})
}
