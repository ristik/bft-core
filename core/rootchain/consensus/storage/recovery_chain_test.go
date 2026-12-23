package storage

import (
	"crypto"
	"crypto/sha256"
	"io"
	"log/slog"
	"maps"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/partitions"
	"github.com/unicitynetwork/bft-core/core/rootchain/testutils"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
	"github.com/unicitynetwork/bft-go-base/types"
	"github.com/unicitynetwork/bft-go-base/types/hex"
)

// testChain drives a real BlockStore through the production sequence (add block, process the QC which also commits
// the parent) so that the state messages it produces have the relationships between the block, the QCs, the shard
// states and the committed root which a recovering node has to check.
type testChain struct {
	t            testing.TB
	orch         *partitions.Orchestration
	store        *BlockStore
	nodes        map[types.PartitionID]*chainNode
	highQc       *rctypes.QuorumCert
	round        uint64
	log          *slog.Logger
	counter      uint64
	certifiedEVM bool
	t2           uint64                                 // the shards' timeout in rounds
	skip         uint64                                 // rounds without a block before the next one
	blocks       []*rctypes.BlockData                   // every block proposed
	qcs          []*rctypes.QuorumCert                  // and its certificate
	issued       []*certification.CertificationResponse // the certificates the last processed QC made due
}

// chainNode is a validator of a test shard; more are the others of an EVM shard with several.
type chainNode struct {
	info   *types.NodeInfo
	signer abcrypto.Signer
	more   []*chainNode
}

type chainShard struct {
	partition types.PartitionID
	// key, if set, makes the validator deterministic (the configuration hash is then the same in every process)
	key string
	// epochs lists the root rounds at which the epochs 0, 1, ... of the shard start
	epochStarts []uint64
	// params are the partition parameters of every epoch's configuration (the proof configuration among them)
	params map[string]string
	// evm, if set, makes it an EVM shard with so many validators, whose leaders follow the fixed order
	evm int
}

func newTestChain(t testing.TB, shards ...chainShard) *testChain {
	t.Helper()
	return newTestChainIn(t, t.TempDir(), shards...)
}

// newTestChainIn is newTestChain with the databases in the given directory (which outlives the test).
func newTestChainIn(t testing.TB, dir string, shards ...chainShard) *testChain {
	t.Helper()
	db, err := NewBoltStorage(filepath.Join(dir, "blocks.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	return newTestChainOn(t, dir, db, shards...)
}

// newTestChainOn is newTestChainIn with the given block storage.
func newTestChainOn(t testing.TB, dir string, db PersistentStore, shards ...chainShard) *testChain {
	t.Helper()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	orch, err := partitions.NewOrchestration(5, filepath.Join(dir, "orchestration.db"), log)
	require.NoError(t, err)
	t.Cleanup(func() { _ = orch.Close() })
	c := &testChain{t: t, orch: orch, nodes: map[types.PartitionID]*chainNode{}, log: log, round: 1, t2: 10}
	for _, s := range shards {
		var node *chainNode
		if s.key != "" {
			k := sha256.Sum256([]byte(s.key))
			signer, err := abcrypto.NewInMemorySecp256K1SignerFromKey(k[:])
			require.NoError(t, err)
			verifier, err := signer.Verifier()
			require.NoError(t, err)
			pub, err := verifier.MarshalPublicKey()
			require.NoError(t, err)
			node = &chainNode{info: &types.NodeInfo{NodeID: s.key, SigKey: pub, Stake: 1}, signer: signer}
		} else {
			tt, ok := t.(*testing.T)
			require.True(t, ok, "a generated test node needs a *testing.T")
			tn := testutils.NewTestNode(tt)
			node = &chainNode{info: tn.NodeInfo(tt), signer: tn.Signer}
		}
		c.nodes[s.partition] = node
		validators, typeID := []*types.NodeInfo{node.info}, types.PartitionTypeID(1)
		if s.evm > 0 {
			typeID = EVMPartitionTypeID
			for len(validators) < s.evm {
				tn := testutils.NewTestNode(t.(*testing.T))
				node.more = append(node.more, &chainNode{info: tn.NodeInfo(t.(*testing.T)), signer: tn.Signer})
				validators = append(validators, node.more[len(node.more)-1].info)
			}
		}
		for epoch, start := range s.epochStarts {
			conf := &types.PartitionDescriptionRecord{
				Version: 1, NetworkID: 5, PartitionID: s.partition, PartitionTypeID: typeID, ShardID: types.ShardID{},
				UnitIDLen: 256, TypeIDLen: 32, T2Timeout: 2500 * time.Millisecond,
				Validators: validators, Epoch: uint64(epoch), EpochStart: start, PartitionParams: maps.Clone(s.params),
			}
			require.NoError(t, AssignIndependentEVMIDs(conf))
			require.NoError(t, orch.AddShardConfig(conf))
		}
	}
	c.store, err = New(crypto.SHA256, db, orch, log, GenesisPins{})
	require.NoError(t, err)
	c.highQc = c.store.GetHighQc()
	return c
}

// chainVerifier verifies IR change requests the way the consensus manager does: against the shard's state in the
// parent block with its reference.
type chainVerifier struct{ store *BlockStore }

// chainVerifierT2 is chainVerifier with another T2 in rounds than its 10.
type chainVerifierT2 struct {
	store *BlockStore
	t2    uint64
}

func (v chainVerifierT2) VerifyIRChangeReq(round uint64, parent *ShardInfo, req *rctypes.IRChangeReq) (*types.InputRecord, error) {
	return req.VerifyAgainst(parent, parent.IR, parent.Reference.Round, round, v.t2)
}

func (v chainVerifier) VerifyIRChangeReq(round uint64, parent *ShardInfo, req *rctypes.IRChangeReq) (*types.InputRecord, error) {
	return req.VerifyAgainst(parent, parent.IR, parent.Reference.Round, round, 10)
}

// next adds the next round block with a quorum change request for each of the partitions (the shards which are
// not listed are unchanged) and processes the QC of it, which commits the previous round.
func (c *testChain) next(changed ...types.PartitionID) {
	c.t.Helper()
	c.process(c.propose(changed, nil))
}

// process is the arrival of the QC: the store processes it (which commits the parent round) and the next block carries it.
func (c *testChain) process(qc *rctypes.QuorumCert) {
	c.t.Helper()
	var err error
	c.issued, err = c.store.ProcessQc(qc)
	require.NoError(c.t, err)
	c.highQc = qc
}

// propose adds the next round block (a quorum change request for each of the changed partitions, a T2 timeout request for each of the
// timed out ones) on the QC processed last, and returns the QC the block gets, which is not processed yet: until it is, the block and its
// parent are pending.
func (c *testChain) propose(changed, timedOut []types.PartitionID) *rctypes.QuorumCert {
	c.t.Helper()
	parent := c.round
	c.round += 1 + c.skip
	c.skip = 0
	c.counter++
	payload := &rctypes.Payload{}
	// a shard whose configuration switches in this very block gets no request in it (the executor refuses one, ErrShardSwitching): its change
	// waits for the next block, as a proposer's would
	switching, err := c.store.SwitchingShardsForBlock(parent, c.round)
	require.NoError(c.t, err)
	parents, err := c.store.RequestParents(parent, c.highQc)
	require.NoError(c.t, err)
	for _, p := range changed {
		if _, ok := switching[types.PartitionShardID{PartitionID: p, ShardID: types.ShardID{}.Key()}]; ok {
			continue
		}
		si, _ := parents.Shard(p, types.ShardID{})
		require.NotNil(c.t, si, "the parent holds the shard")
		if si.Reference.Inherited {
			continue // its last change is not certified on this branch yet: the change waits, as a proposer's would
		}
		require.True(c.t, si.Reference.Known(), "a shard can change after its first certification only")
		ir := &types.InputRecord{
			Version: 1, RoundNumber: si.TR.Round, Epoch: si.TR.Epoch, PreviousHash: si.RootHash,
			Hash: []byte{byte(c.counter), byte(p), 1}, BlockHash: []byte{byte(c.counter), 2}, SummaryValue: []byte{},
			Timestamp: si.Reference.Time, SumOfEarnedFees: 3,
		}
		if c.certifiedEVM {
			ir.Hash = append(ir.Hash, make([]byte, 32-len(ir.Hash))...)
			ir.BlockHash = append(ir.BlockHash, make([]byte, 32-len(ir.BlockHash))...)
		}
		var signed []*certification.BlockCertificationRequest
		for _, node := range append([]*chainNode{c.nodes[p]}, c.nodes[p].more...) {
			bcr := &certification.BlockCertificationRequest{PartitionID: p, ShardID: types.ShardID{}, NodeID: node.info.NodeID, InputRecord: ir, BlockSize: 5, StateSize: 7}
			require.NoError(c.t, bcr.Sign(node.signer))
			signed = append(signed, bcr)
		}
		payload.Requests = append(payload.Requests, &rctypes.IRChangeReq{Partition: p, CertReason: rctypes.Quorum, Requests: signed})
	}
	for _, p := range timedOut {
		payload.Requests = append(payload.Requests, &rctypes.IRChangeReq{Partition: p, CertReason: rctypes.T2Timeout})
	}
	bd := &rctypes.BlockData{Author: "chain", Round: c.round, Epoch: rctypes.GenesisRootEpoch, Timestamp: types.GenesisTime + c.round, Payload: payload, Qc: c.highQc}
	root, err := c.store.Add(bd, chainVerifierT2{c.store, c.t2})
	require.NoError(c.t, err)
	vi := &rctypes.RoundInfo{Version: 1, RoundNumber: c.round, ParentRoundNumber: parent, Epoch: bd.Epoch, Timestamp: bd.Timestamp, CurrentRootHash: root}
	vh, err := vi.Hash(crypto.SHA256)
	require.NoError(c.t, err)
	parentBlock, err := c.store.Block(parent)
	require.NoError(c.t, err)
	qc := &rctypes.QuorumCert{
		VoteInfo: vi,
		// the commit info is the one of the committed (parent) round, as the safety module builds it
		LedgerCommitInfo: &types.UnicitySeal{Version: 1, NetworkID: 5, RootChainRoundNumber: parent, Epoch: parentBlock.BlockData.Epoch, Timestamp: parentBlock.BlockData.Timestamp,
			Hash: parentBlock.RootHash, PreviousHash: vh},
		Signatures: map[string]hex.Bytes{"x": {1}},
	}
	if c.round != parent+1 { // the certificate of a block after a gap commits nothing
		qc.LedgerCommitInfo = &types.UnicitySeal{Version: 1, NetworkID: 5, PreviousHash: vh}
	}
	c.blocks, c.qcs = append(c.blocks, bd), append(c.qcs, qc)
	return qc
}

func (c *testChain) state() *abdrc.StateMsg {
	c.t.Helper()
	sm, err := c.store.GetState()
	require.NoError(c.t, err)
	return sm
}

// received is the state message as it arrives from the network.
func received(t *testing.T, sm *abdrc.StateMsg) *abdrc.StateMsg {
	t.Helper()
	raw, err := types.Cbor.Marshal(sm)
	require.NoError(t, err)
	var out abdrc.StateMsg
	require.NoError(t, types.Cbor.Unmarshal(raw, &out))
	return &out
}

func (c *testChain) recoverInto(sm *abdrc.StateMsg) (*BlockStore, PersistentStore, error) {
	c.t.Helper()
	db, err := NewBoltStorage(filepath.Join(c.t.TempDir(), "recovered.db"))
	require.NoError(c.t, err)
	c.t.Cleanup(func() { _ = db.Close() })
	bs, err := NewFromState(crypto.SHA256, sm.CommittedHead, db, c.orch, c.log, GenesisPins{})
	return bs, db, err
}

func Test_Chain_NormalRecoveryRoundTrip(t *testing.T) {
	c := newTestChain(t, chainShard{partition: 1, epochStarts: []uint64{1}}, chainShard{partition: 2, epochStarts: []uint64{1}})
	c.next() // round 2 activates the shards, the commit of it (by round 3) certifies them
	c.next()
	c.next(1)    // round 4: shard 1 changes
	c.next(1, 2) // round 5
	c.next(1)    // round 6: shard 2 unchanged since round 5
	sm := received(t, c.state())
	bs, _, err := c.recoverInto(sm)
	require.NoError(t, err)
	require.Equal(t, c.store.tree().root.data.RootHash, bs.tree().root.data.RootHash)
}

func TestRecoverFromStateKeepsTheRecordFetcher(t *testing.T) {
	c := newTestChain(t, chainShard{partition: 1, epochStarts: []uint64{1}})
	c.next()
	c.next()
	head := received(t, c.state()).CommittedHead
	recs := chainOf(4)
	fetcher := &sliceFetcher{recs: recs}
	c.store.SetRecordFetcher(fetcher)
	db := c.store.GetDB().(RecordStore)
	require.NoError(t, db.AppendRecords(recs[:3]))

	replacement, err := c.store.RecoverFromState(head)
	require.NoError(t, err)
	require.NoError(t, replacement.ensureRetainedPrefix(&handoffstate.ControlState{Pos: stateOver(recs).Bytes()}))
	require.Equal(t, 1, fetcher.calls)
	retained, err := db.Records(0, len(recs))
	require.NoError(t, err)
	require.Equal(t, recs, retained)
}

// consistentHeadQCs returns the QC of the block and the commit QC which commits it, with the relationships the
// consensus produces (see validateRecoveredHead).
func consistentHeadQCs(t *testing.T, b *ExecutedBlock) (qc, commitQc *rctypes.QuorumCert) {
	t.Helper()
	bd := b.BlockData
	qc = &rctypes.QuorumCert{
		VoteInfo:         &rctypes.RoundInfo{Version: 1, RoundNumber: bd.Round, ParentRoundNumber: bd.GetParentRound(), Epoch: bd.Epoch, Timestamp: bd.Timestamp, CurrentRootHash: b.RootHash},
		LedgerCommitInfo: &types.UnicitySeal{Version: 1, NetworkID: 5, PreviousHash: []byte{1}},
		Signatures:       map[string]hex.Bytes{"x": {1}},
	}
	vi := &rctypes.RoundInfo{Version: 1, RoundNumber: bd.Round + 1, ParentRoundNumber: bd.Round, Epoch: bd.Epoch, Timestamp: bd.Timestamp + 1, CurrentRootHash: []byte{2}}
	vh, err := vi.Hash(crypto.SHA256)
	require.NoError(t, err)
	commitQc = &rctypes.QuorumCert{
		VoteInfo:         vi,
		LedgerCommitInfo: &types.UnicitySeal{Version: 1, NetworkID: 5, RootChainRoundNumber: bd.Round, Epoch: bd.Epoch, Timestamp: bd.Timestamp, Hash: b.RootHash, PreviousHash: vh},
		Signatures:       map[string]hex.Bytes{"x": {1}},
	}
	return qc, commitQc
}
