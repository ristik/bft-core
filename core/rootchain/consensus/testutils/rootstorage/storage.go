package rootstorage

import (
	"crypto"
	"log/slog"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/partitions"
	testlogger "github.com/unicitynetwork/bft-core/internal/testutils/logger"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
	"github.com/unicitynetwork/bft-go-base/types"
)

func CreateStorage(t *testing.T, shardConf *types.PartitionDescriptionRecord, signers map[string]abcrypto.Signer, log *slog.Logger) (storage.BoltDB, *partitions.Orchestration) {
	dir := t.TempDir()

	// These stores are throwaway: the tests using this fixture assert consensus and recovery behaviour,
	// not durability, and every commit syncing made them measure the host's disk-flush cost instead.
	// On macOS a synced bbolt commit costs ~115 ms with four stores committing at once (F_FULLFSYNC),
	// against ~4 ms on Linux, and a node makes several before each vote — so rounds ran at 500–600 ms and
	// Test_rootNetworkRunning and Test_recoverState missed their budgets there while passing on Linux
	// (#127; docs/design/f1e-consensus-test-failures.md). Production stores keep syncing.
	rootDB, err := storage.NewBoltStorage(filepath.Join(dir, "rootchain.db"), storage.WithNoSync())
	require.NoError(t, err)
	t.Cleanup(func() { _ = rootDB.Close() })
	genesisBlock := newTestGenesisBlock(t, shardConf, signers)
	require.NoError(t, rootDB.WriteBlock(genesisBlock, true))

	orchestration, err := partitions.NewOrchestration(shardConf.NetworkID, filepath.Join(dir, "orchestration.db"), log, partitions.WithNoSync())
	require.NoError(t, err)
	t.Cleanup(func() { _ = orchestration.Close() })
	require.NoError(t, orchestration.AddShardConfig(shardConf))

	return rootDB, orchestration
}

func newTestGenesisBlock(t *testing.T, shardConf *types.PartitionDescriptionRecord, signers map[string]abcrypto.Signer) *storage.ExecutedBlock {
	hashAlgo := crypto.SHA256
	genesisBlock := &drctypes.BlockData{
		Version:   1,
		Author:    "testgenesis",
		Round:     drctypes.GenesisRootRound,
		Epoch:     drctypes.GenesisRootEpoch,
		Timestamp: types.GenesisTime,
		Payload:   &drctypes.Payload{},
		Qc:        nil, // no parent QC
	}

	si, err := storage.NewShardInfo(shardConf, hashAlgo)
	require.NoError(t, err)

	// the genesis block is committed by its own certificate, whose seal is the shard's first
	si.Reference = drctypes.ShardReference{Round: genesisBlock.Round, Time: genesisBlock.Timestamp, Epoch: genesisBlock.Epoch}
	psID := types.PartitionShardID{PartitionID: shardConf.PartitionID, ShardID: shardConf.ShardID.Key()}
	executedBlock := &storage.ExecutedBlock{
		BlockData: genesisBlock,
		HashAlgo:  hashAlgo,
		ShardState: storage.ShardStates{
			States:  map[types.PartitionShardID]*storage.ShardInfo{psID: si},
			Changed: storage.ShardSet{psID: {}},
		},
	}
	ut, _, err := executedBlock.ShardState.UnicityTree(hashAlgo)
	require.NoError(t, err)
	commitQc := createCommitQc(t, genesisBlock, ut.RootHash(), hashAlgo, signers, shardConf.NetworkID)
	// the same QC accepts the genesis block and commits it, usually commit comes later
	executedBlock.Qc, executedBlock.CommitQc, executedBlock.RootHash = commitQc, commitQc, commitQc.LedgerCommitInfo.Hash

	crs, err := executedBlock.GenerateCertificates(commitQc, executedBlock.ShardState.Changed, testlogger.New(t))
	require.NoError(t, err)
	require.Len(t, crs, 1)
	require.NotNil(t, si.LastCR)
	require.NotNil(t, si.LastCR.UC)

	// Changed set was necessary to generate certificates with GenerateCertificates,
	// clear it so that certificates won't be generated again when CM is run
	clear(executedBlock.ShardState.Changed)
	return executedBlock
}

func createCommitQc(t *testing.T, genesisBlock *drctypes.BlockData, rootHash []byte, hashAlgo crypto.Hash, signers map[string]abcrypto.Signer, network types.NetworkID) *drctypes.QuorumCert {
	// Info about the round that commits the genesis block.
	// GenesisRootRound "produced" the genesis block and also commits it.
	commitRoundInfo := &drctypes.RoundInfo{
		Version:           1,
		RoundNumber:       genesisBlock.Round,
		Epoch:             genesisBlock.Epoch,
		Timestamp:         genesisBlock.Timestamp,
		ParentRoundNumber: 0, // no parent block
		CurrentRootHash:   rootHash,
	}
	commitRoundInfoHash, err := commitRoundInfo.Hash(hashAlgo)
	require.NoError(t, err)

	// QC that commits the genesis block
	commitQc := &drctypes.QuorumCert{
		VoteInfo: commitRoundInfo,
		LedgerCommitInfo: &types.UnicitySeal{
			Version:   1,
			NetworkID: network,
			// Usually the round that gets committed is different from
			// the round that commits, but for genesis block they are the same.
			RootChainRoundNumber: commitRoundInfo.RoundNumber,
			Epoch:                commitRoundInfo.Epoch,
			Timestamp:            commitRoundInfo.Timestamp,
			Hash:                 commitRoundInfo.CurrentRootHash,
			PreviousHash:         commitRoundInfoHash,
		},
	}

	for nodeID, signer := range signers {
		require.NoError(t, commitQc.LedgerCommitInfo.Sign(nodeID, signer))
	}
	commitQc.Signatures = commitQc.LedgerCommitInfo.Signatures
	return commitQc
}
