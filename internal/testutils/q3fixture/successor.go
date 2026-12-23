package q3fixture

import (
	"crypto"
	"fmt"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/partitions"
	"github.com/unicitynetwork/bft-core/internal/testutils/logger"
	"github.com/unicitynetwork/bft-go-base/types"
)

// SuccessorChain is the chain of the activated epoch on one root that installed the activation: the blocks are executed by the root's own
// block store and certified by the whole activated committee, one second and one round after another.
type SuccessorChain struct {
	Store     *storage.BlockStore
	committee Fixture // the fixture with the activated committee in the place of the one that signs
	last      *rctypes.BlockData
	qc        *rctypes.QuorumCert
}

// ExecuteSuccessor installs the activation on a new root, from the checkpoint and the candidate a handoff package carries. No block of the
// epoch exists yet.
func (f *Fixture) ExecuteSuccessor(t *testing.T) *SuccessorChain {
	t.Helper()
	dir, log := t.TempDir(), logger.NOP()
	db, err := storage.NewBoltStorage(filepath.Join(dir, "root.db"), storage.WithNoSync())
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	orchestration, err := partitions.NewOrchestration(Network, filepath.Join(dir, "orchestration.db"), log, partitions.WithNoSync())
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, orchestration.Close()) })
	require.NoError(t, orchestration.AddShardConfig(f.ShardConf))
	require.NoError(t, orchestration.SetGenesisIdentities(f.ShardConf.PartitionID, f.ShardConf.ShardID, f.Incumbent))
	for _, conf := range f.ExtraConfs {
		require.NoError(t, orchestration.AddShardConfig(conf))
	}
	store, err := storage.NewFromCheckpoint(crypto.SHA256, f.Snapshot, db, orchestration, log, storage.GenesisPins{}, storage.ProfileHandoff)
	require.NoError(t, err)

	entry := f.History.Tip()
	v, g, ok := entry.Handoff()
	require.True(t, ok)
	body := entry.BodyID()
	require.NoError(t, store.RetainHandoffArtifacts(body[:], entry.BodyEncoding(), f.Candidate))
	anchor, err := store.InstallEpochAnchor(f.Snapshot, v, g)
	require.NoError(t, err)
	c := &SuccessorChain{Store: store, committee: *f,
		last: &rctypes.BlockData{Epoch: entry.Epoch(), Round: anchor.Slot, Timestamp: f.Snapshot.Block.Timestamp, Anchor: anchor}}
	c.committee.OldNodes, c.committee.OldEpoch = f.NewNodes, entry.Epoch()
	c.committee.OldSigning, err = f.History.Signing(entry.Epoch())
	require.NoError(t, err)
	return c
}

// successorRequests is the EVM shard's request history at the activation: the configuration it started with and the assignment of the
// committed candidate, whose weights the shard's requests are counted with.
type successorRequests struct {
	history *q3format.History
	chain   []*storage.RequestActivation
}

// RequestHistory is the history a request verifier judges the shard's requests under.
func (c *SuccessorChain) RequestHistory(t *testing.T) storage.RequestHistory {
	t.Helper()
	f := &c.committee
	genesis, err := f.History.ForEpoch(1)
	require.NoError(t, err)
	genesisBody := genesis.BodyID()
	anchor, err := storage.NewRequestAnchor(f.ShardConf, crypto.SHA256, genesis.Epoch(), genesisBody[:], 1)
	require.NoError(t, err)
	entry := f.History.Tip()
	v, _, ok := entry.Handoff()
	require.True(t, ok)
	activated, err := storage.ActivationFromVerifiedV3(entry, v.Record, f.Candidate, crypto.SHA256, 1)
	require.NoError(t, err)
	return &successorRequests{history: f.History, chain: []*storage.RequestActivation{anchor, activated}}
}

func (r *successorRequests) Network() uint64 { return Network }
func (r *successorRequests) Version() uint64 { return 1 }

func (r *successorRequests) Chain(partition types.PartitionID, shard types.ShardID) ([]*storage.RequestActivation, error) {
	if partition != PartitionID || shard.Length() != 0 {
		return nil, fmt.Errorf("no request history of shard %s - %s", partition, shard)
	}
	return r.chain, nil
}

func (r *successorRequests) RootIdentity(round uint64) (uint64, []byte, error) {
	entry, err := r.history.ForRound(round)
	if err != nil {
		return 0, nil, err
	}
	body := entry.BodyID()
	return entry.Epoch(), body[:], nil
}

// Block executes the next block with the given requests and certifies it. The certificate commits the block before it, and what the root
// hands out for that one is returned: nothing for the first block of the epoch.
func (c *SuccessorChain) Block(t *testing.T, verifier storage.IRChangeReqVerifier, requests ...*rctypes.IRChangeReq) []*certification.CertificationResponse {
	t.Helper()
	parent := c.last
	block := &rctypes.BlockData{Version: rctypes.VersionHandoff, Epoch: parent.Epoch, Round: parent.Round + 1, Timestamp: parent.Timestamp + 1,
		Payload: &rctypes.Payload{Version: rctypes.VersionHandoff, Requests: requests}, Qc: c.qc}
	if c.qc == nil {
		block.Anchor = parent.Anchor
	}
	root, err := c.Store.Add(block, verifier)
	require.NoError(t, err)
	seal := &types.UnicitySeal{Version: 1}
	if c.qc != nil {
		seal = &types.UnicitySeal{Version: 1, NetworkID: Network, RootChainRoundNumber: parent.Round, Epoch: parent.Epoch, Timestamp: parent.Timestamp,
			Hash: c.qc.VoteInfo.CurrentRootHash}
	}
	c.qc = c.committee.signBlock(t, &rctypes.RoundInfo{Version: 1, RoundNumber: block.Round, ParentRoundNumber: parent.Round, Epoch: block.Epoch,
		Timestamp: block.Timestamp, CurrentRootHash: root}, seal)
	c.last = block
	certificates, err := c.Store.ProcessQc(c.qc)
	require.NoError(t, err)
	return certificates
}
