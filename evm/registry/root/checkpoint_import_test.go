package vrroot

import (
	"encoding/json"
	"maps"
	"os"
	"testing"

	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/tracing"
	"github.com/ethereum/go-ethereum/core/vm"
	"github.com/ethereum/go-ethereum/core/vm/runtime"
	"github.com/stretchr/testify/require"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus"
	"github.com/unicitynetwork/bft-core/core/rootrecords"
	"github.com/unicitynetwork/bft-core/evm/pos/state/evmstatetest"
	b1registry "github.com/unicitynetwork/bft-core/evm/registry/artifact"
	vrstate "github.com/unicitynetwork/bft-core/evm/registry/state"
	"github.com/unicitynetwork/bft-core/internal/testutils/vrhandofffix"
	"github.com/unicitynetwork/bft-go-base/types"
)

type importSource []rootrecords.Record

func (s importSource) Record(i uint64) (rootrecords.Record, error) {
	if i >= uint64(len(s)) {
		return rootrecords.Record{}, rootrecords.ErrIndex
	}
	return s[i], nil
}

// Execute the system call for the closure, Ack + Boundary, and a caught-up block. The fixture supplies
// the open phase of the next shard block. Carry every SSTORE into the new
// proof trie, including the registry's own record and deduplication slots.
func importRecords(t *testing.T, voter *checkpointVRRoot, seal evmstatetest.Contract, round uint64) evmstatetest.Contract {
	t.Helper()
	store := voter.cm.VRStore()
	snapshot, err := store.GetState()
	require.NoError(t, err)
	head := snapshot.CommittedHead
	src, err := rootrecords.DecodeState(head.Control.Pos)
	require.NoError(t, err)
	page, err := store.Records(0, 3)
	require.NoError(t, err)
	require.Len(t, page, int(src.Count))
	progress, err := src.Progress(head.Block.Round)
	require.NoError(t, err)
	slot := func(name string) common.Hash {
		return common.Hash(vrword.Keccak([]byte("unicity.seal-registry/" + name)))
	}
	word := func(key [32]byte) uint64 {
		v, err := vrword.WordU64(seal.Storage[key])
		require.NoError(t, err)
		return v
	}
	reg := rootrecords.Registry{Count: word(vrstate.SealRecordCount), Tip: seal.Storage[vrstate.SealRecordTip],
		Progress: word(vrstate.SealProgress), UCTime: word(slot("records.ucTime")),
		TargetCount: word(vrstate.SealTargetCount), TargetTip: seal.Storage[slot("records.targetTip")]}
	if reg.Count > 0 {
		reg.Last = &page[reg.Count-1]
	}
	batch, err := rootrecords.BuildImport(importSource(page), rootrecords.Cursor{Progress: progress, UCTime: head.Block.Timestamp, TargetCount: src.Count, TargetTip: src.Tip}, reg)
	require.NoError(t, err)
	if reg.Count == 0 {
		require.Len(t, batch.Entries, 1)
		require.Equal(t, rootrecords.KindClosure, batch.Entries[0].Record.Kind)
	} else if reg.Count == 1 {
		require.Len(t, batch.Entries, 2)
		require.Equal(t, rootrecords.KindAck, batch.Entries[0].Record.Kind)
		require.Equal(t, rootrecords.KindBoundary, batch.Entries[1].Record.Kind)
	} else {
		require.EqualValues(t, 3, reg.Count)
		require.Empty(t, batch.Entries)
	}
	var artifact struct {
		ABI             abi.ABI
		SystemCaller    common.Address
		RegistryAddress common.Address
	}
	raw, err := os.ReadFile("../artifact/seal-registry.json")
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(raw, &artifact))
	addr := artifact.RegistryAddress
	require.Equal(t, common.Address(seal.Addr), addr)
	code, err := b1registry.Runtime()
	require.NoError(t, err)
	require.Equal(t, seal.CodeHash, [32]byte(vrword.Keccak(code)))
	type record struct {
		Index                 uint64
		RecordID, Predecessor [32]byte
		Kind                  uint8
		Progress, UcTime      uint64
		Data                  []byte
	}
	type entry struct {
		Record      record
		ClosedEpoch uint64
	}
	var entries []entry
	for _, e := range batch.Entries {
		r := e.Record
		entries = append(entries, entry{record{r.Index, r.ID, r.Predecessor, uint8(r.Kind), r.Progress, r.UCTime, r.Data}, e.ClosedEpoch})
	}
	input, err := artifact.ABI.Pack("importRootRecords", round, batch.Progress, batch.UCTime, batch.TargetCount, batch.TargetTip, entries)
	require.NoError(t, err)
	db, err := state.New(common.Hash{}, state.NewDatabaseForTesting())
	require.NoError(t, err)
	db.SetCode(addr, code)
	for k, v := range seal.Storage {
		db.SetState(addr, k, v)
	}
	seal.Storage = maps.Clone(seal.Storage)
	for k, v := range map[common.Hash]uint64{slot("phase"): 1, slot("outcomes.round"): round} {
		seal.Storage[k] = vrword.U64(v)
		db.SetState(addr, k, seal.Storage[k])
	}
	cfg := &runtime.Config{State: db, Origin: artifact.SystemCaller, GasLimit: 30_000_000}
	cfg.EVMConfig.Tracer = &tracing.Hooks{OnOpcode: func(_ uint64, op byte, _, _ uint64, scope tracing.OpContext, _ []byte, _ int, _ error) {
		if vm.OpCode(op) == vm.SSTORE {
			stack := scope.StackData()
			seal.Storage[stack[len(stack)-1].Bytes32()] = stack[len(stack)-2].Bytes32()
		}
	}}
	out, _, err := runtime.Call(addr, input, cfg)
	require.NoError(t, err, "importRootRecords returned %x", out)
	for k, v := range seal.Storage {
		require.Equal(t, common.Hash(v), db.GetState(addr, k))
	}
	require.Equal(t, common.Hash(vrword.U64(src.Count)), db.GetState(addr, vrstate.SealRecordCount))
	require.Equal(t, common.Hash(src.Tip), db.GetState(addr, vrstate.SealRecordTip))
	return seal
}

func certifyImport(t *testing.T, f *vrhandofffix.Fixture, collectors []*checkpointVRRoot, seal, registry, stake evmstatetest.Contract, pins vrstate.Pins, original *evmstatetest.World) (evmstatetest.Contract, *evmstatetest.World, [32]byte) {
	t.Helper()
	p, s := f.RC.Installed.PartitionID, f.RC.Installed.ShardID
	si, err := collectors[0].cm.ShardInfo(p, s)
	require.NoError(t, err)
	require.NotNil(t, si.LastCR)
	prev, tr := si.LastCR.UC, si.LastCR.Technical
	applied := importRecords(t, collectors[0], seal, tr.Round)
	world := evmstatetest.NewWorld(t, registry, applied, stake)
	stateRoot := world.Root()
	blockHash := vrword.Keccak(prev.InputRecord.BlockHash, stateRoot[:])
	for _, r := range collectors {
		r.cm.SetCustodyProver(checkpointVRProofSource{world: world, pins: pins, block: blockHash, original: original, parent: [32]byte(prev.InputRecord.BlockHash)})
	}
	change := consensus.IRChangeRequest{RootEpoch: 2, Partition: p, Shard: s, Reason: consensus.Quorum}
	for _, i := range []uint64{1, 2, 4} {
		m := f.Members[i]
		req := &certification.BlockCertificationRequest{PartitionID: p, ShardID: s, NodeID: m.EVM, InputRecord: &types.InputRecord{
			Version: 1, Epoch: tr.Epoch, RoundNumber: tr.Round, PreviousHash: prev.InputRecord.Hash, Hash: stateRoot[:], BlockHash: blockHash[:], SummaryValue: []byte{1}, Timestamp: prev.UnicitySeal.Timestamp}}
		require.NoError(t, req.Sign(m.EK.Signer))
		change.Requests = append(change.Requests, req)
	}
	for _, r := range collectors {
		require.NoError(t, r.cm.RequestCertification(t.Context(), change))
	}
	return applied, world, blockHash
}
