package vrhandofffix

import (
	"bytes"
	"crypto"
	"path/filepath"

	"github.com/stretchr/testify/require"
	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	"github.com/unicitynetwork/bft-core/core/epoch/runtime"
	epochtrust "github.com/unicitynetwork/bft-core/core/epoch/trust"
	"github.com/unicitynetwork/bft-core/core/handoff/assignment"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/partitions"
	"github.com/unicitynetwork/bft-core/evm/registry/state"
	"github.com/unicitynetwork/bft-core/internal/testutils/logger"
	"github.com/unicitynetwork/bft-go-base/types"
)

// Executor opens a real block store over the authenticated input the fixture certifies.
func (f *Fixture) Executor(stateRoot [32]byte, prepare func(*storage.ExecutedBlock, []byte)) (*storage.BlockStore, *storage.ExecutedBlock) {
	t := f.T
	t.Helper()
	pdr := *f.RC.Installed
	pdr.Epoch, pdr.EpochStart = 0, 1
	pdr.PartitionParams[epochtrust.CouplingParam] = "true"
	log := logger.New(t)
	orch, err := partitions.NewOrchestration(pdr.NetworkID, filepath.Join(t.TempDir(), "orch.db"), log, partitions.WithNoSync())
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, orch.Close()) })
	orch.EnableHandoffProfile()
	require.NoError(t, orch.InitGenesisShardConfigs(&pdr))
	require.NoError(t, orch.SetGenesisIdentities(pdr.PartitionID, pdr.ShardID, f.K))

	db, err := storage.NewBoltStorage(filepath.Join(t.TempDir(), "blocks.db"), storage.WithNoSync())
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	require.NoError(t, db.SetNetworkProfile(storage.ProfileHandoff))
	state := rootregistry.GenesisRootState(1, uint32(len(f.K)))
	registry, err := state.Encode()
	require.NoError(t, err)
	genesisPins := storage.GenesisPins{Registry: registry}
	parent, err := storage.NewGenesisBlock(orch.NetworkID(), crypto.SHA256, genesisPins, storage.ProfileHandoff)
	require.NoError(t, err)
	parent.BlockData.Round, parent.BlockData.Timestamp = 10, 950
	si, err := storage.NewShardInfo(&pdr, crypto.SHA256)
	require.NoError(t, err)
	root := stateRoot
	si.IR = &types.InputRecord{Version: 1, RoundNumber: si.TR.Round - 1, Epoch: si.TR.Epoch, Hash: root[:],
		BlockHash: bytes.Clone(f.Src.EVMBlockHash), Timestamp: 950}
	shard := types.PartitionShardID{PartitionID: pdr.PartitionID, ShardID: pdr.ShardID.Key()}
	parent.ShardState.States[shard] = si
	var nodes []*types.NodeInfo
	for _, id := range f.K {
		nodes = append(nodes, &types.NodeInfo{NodeID: id.RootNodeID, SigKey: id.RootKey, Stake: id.Weight})
	}
	tb, err := types.NewTrustBase(pdr.NetworkID, nodes)
	require.NoError(t, err)
	for _, id := range f.K {
		require.NoError(t, tb.Sign(id.RootNodeID, f.ByStaking(id.StakingID).RK.Signer))
	}
	if prepare != nil {
		predecessor, err := tb.Hash(crypto.SHA256)
		require.NoError(t, err)
		prepare(parent, predecessor)
	}
	tree, _, err := parent.ShardState.UnicityTree(crypto.SHA256)
	require.NoError(t, err)
	parent.RootHash = tree.RootHash()
	parent.CommitQc.VoteInfo.RoundNumber = parent.GetRound()
	parent.CommitQc.VoteInfo.CurrentRootHash = parent.RootHash
	parent.CommitQc.LedgerCommitInfo.RootChainRoundNumber = parent.GetRound()
	parent.CommitQc.LedgerCommitInfo.Hash = parent.RootHash
	require.NoError(t, db.WriteBlock(parent, true))

	store, err := storage.New(crypto.SHA256, db, orch, log, genesisPins, storage.ProfileHandoff)
	require.NoError(t, err)
	require.NoError(t, store.ConfigureHandoffAuthority(tb))
	require.NoError(t, store.EnableV3Freeze(q3active.FreezeRules{Config: f.BC.Config}))
	parent, err = store.Block(10)
	require.NoError(t, err)
	return store, parent
}

func Child(parent *storage.ExecutedBlock, time uint64, records [][]byte, controls ...rctypes.PosControl) *rctypes.BlockData {
	return &rctypes.BlockData{Version: rctypes.VersionHandoff, Round: parent.GetRound() + 1, Epoch: parent.BlockData.Epoch, Timestamp: time,
		Payload: &rctypes.Payload{Version: rctypes.VersionHandoff, HandoffRecords: records, PosControls: controls},
		Qc:      &rctypes.QuorumCert{VoteInfo: &rctypes.RoundInfo{RoundNumber: parent.GetRound(), Epoch: parent.BlockData.Epoch, CurrentRootHash: parent.RootHash}}}
}

type noClosures struct{}

func (noClosures) VerifyClosure([]byte, uint64, assignment.Deployment) (storage.ClosureFacts, error) {
	return storage.ClosureFacts{}, storage.ErrPosControlRefused
}

// Services installs the registry proof authority and the executor's witness store.
func (f *Fixture) Services(pins vrstate.Pins, store *storage.BlockStore) *storage.PosServices {
	return &storage.PosServices{Authority: noClosures{}, Witnesses: store,
		Registry: &storage.VRServices{Deployment: f.Dep, State: vrstate.Authority{Pins: pins}}}
}
