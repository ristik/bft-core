package posretire

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/rpc"
	"github.com/stretchr/testify/require"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-core/core/rootrecords"
	recordcodec "github.com/unicitynetwork/bft-core/core/rootrecords/recordcodec"
	"github.com/unicitynetwork/bft-core/evm/pos/state"
	"github.com/unicitynetwork/bft-core/evm/pos/state/evmstatetest"
	"github.com/unicitynetwork/bft-core/evm/registry/schema"
	"github.com/unicitynetwork/bft-core/evm/registry/state"
	"github.com/unicitynetwork/bft-core/internal/testutils/vrhandofffix"
)

const retirementRequestBlock = 1351

var vxHolderAt = [20]byte{0xb0, 19: 2}

type retirementLogRPC struct {
	registry  [20]byte
	proofRoot [32]byte
	proofHash [32]byte
}

func (r retirementLogRPC) BlockNumber() hexutil.Uint64 { return 1400 }

func (r retirementLogRPC) GetBlockByNumber(tag string, full bool) map[string]common.Hash {
	if tag != "finalized" || full {
		return nil
	}
	return map[string]common.Hash{"hash": r.proofHash, "stateRoot": r.proofRoot}
}

func (r retirementLogRPC) Call(args map[string]string, block string) hexutil.Bytes {
	if args["to"] != hexutil.Encode(r.registry[:]) || args["data"] != "0xaa280583"+strings.Repeat("0", 64) || block != "latest" {
		return nil
	}
	holder := make([]byte, 128)
	copy(holder[12:32], vxHolderAt[:])
	return holder
}

func (r retirementLogRPC) GetLogs(filter struct {
	Address common.Address  `json:"address"`
	From    hexutil.Uint64  `json:"fromBlock"`
	To      hexutil.Uint64  `json:"toBlock"`
	Topics  []hexutil.Bytes `json:"topics"`
}) []map[string]any {
	// Frozen topic from testvectors/validator-registry/vr-layout.json. The deployed
	// receipt has id and generation indexed, so both are topics and data is empty.
	const topic = "0x1c365a570b27d3752591f304a03ab5f06fecb66c11b0f7e38b73050e479e8903"
	if filter.Address != vxHolderAt || filter.From > retirementRequestBlock || filter.To < retirementRequestBlock ||
		len(filter.Topics) != 1 || hexutil.Encode(filter.Topics[0]) != topic {
		return nil
	}
	id, generation := vrword.U64(5), vrword.U64(1)
	return []map[string]any{{
		"topics": []string{topic, hexutil.Encode(id[:]), hexutil.Encode(generation[:])},
		"data":   "0x", "blockNumber": hexutil.EncodeUint64(retirementRequestBlock), "removed": false,
	}}
}

func TestVRRetirementRediscoversHistoricalRequestAndExecutesAfterClosure(t *testing.T) {
	ctx := context.Background()
	f := vrhandofffix.New(t)
	pins := vrstate.Pins{Registry: f.Dep.Registry, RegistryCode: f.Dep.RegistryCode, NetworkWord: f.Dep.NetworkWord,
		SealRegistry: vrschema.SealRegistry, SealRegistryCode: vrschema.Keccak([]byte("seal code"))}
	h := recordcodec.HolderRetirement{ID: 5, Generation: 1, RefDigest: vrschema.Keccak([]byte("closed exposure"))}

	// Committee 1–4 has excluded identity 5 and the old assignment's Closure
	// is already ordered. The certified EVM state has applied the record prefix.
	state, err := rootrecords.NewState(0, 1).Commit(5, 1, 6, true, [32]byte{1})
	require.NoError(t, err)
	state, err = state.Block(1, 6)
	require.NoError(t, err)
	state, rec, err := state.Close(0, (storage.ClosureData{AssignmentID: [32]byte{1}, HRound: 5}).Encode(), 10, 1000)
	require.NoError(t, err)
	require.Equal(t, rootrecords.KindClosure, rec.Kind)
	state, ack, err := state.AckBoundary(10, 1000, f.R, [32]byte{1}, f.RC.Installed.Epoch, 0)
	require.NoError(t, err)
	require.Equal(t, rootrecords.KindBoundary, ack[1].Kind)

	holderCode := vrschema.Keccak([]byte("holder code"))
	hw, err := (vrschema.Holder{Holder: vxHolderAt, CodeHash: holderCode, Module: [20]byte{1}, RegisteredEpoch: 1}).Words()
	require.NoError(t, err)
	output := f.Out.State
	output.Status.HolderCount = 1
	registry, seal := vrhandofffix.OutputContracts(t, pins, output, 500)
	for i, word := range hw {
		registry.Storage[vrschema.HolderSlot(h.Holder, uint64(i))] = word
	}
	count := vrword.U64(state.Count)
	seal.Storage[vrstate.SealRecordCount], seal.Storage[vrstate.SealTargetCount] = count, count
	words, err := (vrschema.LiabilityFacts{Requested: true, RefDigest: h.RefDigest, MaxLiabilityAnchor: 5}).Words()
	require.NoError(t, err)
	holder := evmstatetest.Contract{Addr: vxHolderAt, CodeHash: holderCode, Storage: map[[32]byte][32]byte{
		vrschema.LiabilityCursorSlot():                     count,
		vrschema.LiabilityFactsSlot(h.ID, h.Generation, 0): words[0],
		vrschema.LiabilityFactsSlot(h.ID, h.Generation, 1): words[1],
	}}
	world := evmstatetest.NewWorld(t, registry, seal, holder)
	store, parent := f.Executor(world.Root(), func(b *storage.ExecutedBlock, _ []byte) {
		b.ShardState.Control.Pos = state.Bytes()
		for _, shard := range b.ShardState.States {
			shard.IR.BlockHash, shard.IR.PreviousHash = nil, shard.IR.Hash
		}
	})
	store.SetPosServices(f.Services(pins, store))
	evmParent := storage.EVMParent{StateRoot: world.Root()}
	proofBlock := [32]byte(f.Src.EVMBlockHash)

	server := rpc.NewServer()
	require.NoError(t, server.RegisterName("eth", retirementLogRPC{registry: pins.Registry, proofRoot: evmParent.StateRoot, proofHash: proofBlock}))
	t.Cleanup(server.Stop)
	client := rpc.DialInProc(server)
	t.Cleanup(client.Close)
	chain := RPCChain{Client: client, Registry: pins.Registry}
	cfg := Config{
		Deployment: storage.PosDeployment{RootNetwork: f.Dep.RootNetwork,
			Deployment: assignment.Deployment{NetworkWord: f.Dep.NetworkWord, ChainID: f.Dep.ChainID, Custody: f.Dep.Registry}},
		VR:    &pins,
		Chain: chain,
		Proofs: func(blockHash [32]byte) evmstate.ProofSource {
			if blockHash != proofBlock {
				t.Errorf("proof read at %x, want %x", blockHash, proofBlock)
			}
			return world
		},
		StatePath: filepath.Join(t.TempDir(), "vr-retirement-requests.json"),
	}
	discovery, err := New(cfg)
	require.NoError(t, err)
	require.NoError(t, discovery.Poll(ctx), "an upgraded root scans a request already in history")
	discovery.Flush()

	proposer, err := New(cfg)
	require.NoError(t, err)
	require.Equal(t, []storage.RetirementKey{{ID: h.ID, Generation: h.Generation}}, proposer.Pending(),
		"after restart the original indexed request is ready to be proved")
	proposer.Prepare(evmParent)
	var prepared []storage.PreparedRetirement
	require.Eventually(t, func() bool {
		prepared = proposer.Ready(evmParent, 1)
		return len(prepared) == 1
	}, time.Second, time.Millisecond)
	p := prepared[0]
	require.True(t, p.Control.Registry)
	require.Equal(t, evmParent.StateRoot, p.Control.Retire.EVMStateRoot)
	require.Zero(t, p.Control.Retire.EVMBlockHash, "the quiet certificate has a zero block hash")
	require.Equal(t, h.Encode(), p.Control.Data)
	require.NoError(t, store.StoreWitness(p.Witness))
	p.Control.OrderingEpoch, p.Control.OrderingRound = 1, 11

	proposal := vrhandofffix.Child(parent, 1010, nil, p.Control)
	require.NoError(t, proposal.Payload.IsValid())
	_, err = store.Add(proposal, nil)
	require.NoError(t, err)
	b, err := store.Block(11)
	require.NoError(t, err)
	require.Len(t, b.ShardState.Records, 1)
	require.Equal(t, rootrecords.KindHolderRetirement, b.ShardState.Records[0].Kind)
	require.Equal(t, h.Encode(), b.ShardState.Records[0].Data)
	after, err := rootrecords.DecodeState(b.ShardState.Control.Pos)
	require.NoError(t, err)
	ref, ok := after.IsHolderRetired(h.Holder, h.ID, h.Generation)
	require.True(t, ok)
	require.Equal(t, h.RefDigest, ref)

	// A still-cached witness from before SealRegistry imports the record cannot
	// project another record on a child of the block that already ordered it.
	p.Control.OrderingRound++
	_, err = store.Add(vrhandofffix.Child(b, 1020, nil, p.Control), nil)
	require.NoError(t, err)
	again, err := store.Block(12)
	require.NoError(t, err)
	require.Empty(t, again.ShardState.Records)
}
