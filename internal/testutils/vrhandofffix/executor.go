package vrhandofffix

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"github.com/unicitynetwork/bft-core/internal/testutils/identityfix"
	"path/filepath"

	"github.com/stretchr/testify/require"
	q3format "github.com/unicitynetwork/bft-core/core/epoch/format"
	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	"github.com/unicitynetwork/bft-core/core/epoch/runtime"
	epochtrust "github.com/unicitynetwork/bft-core/core/epoch/trust"
	"github.com/unicitynetwork/bft-core/core/handoff/assignment"
	"github.com/unicitynetwork/bft-core/core/keyvaluedb/memorydb"
	"github.com/unicitynetwork/bft-core/core/quorumweight"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/partitions"
	"github.com/unicitynetwork/bft-core/evm/registry/state"
	"github.com/unicitynetwork/bft-core/internal/testutils/logger"
	"github.com/unicitynetwork/bft-go-base/types"
	"github.com/unicitynetwork/bft-go-base/types/hex"
)

// Root is one root's stores at the fixture's checkpoint: the block of round 10 that certified the registry's output, and the committee K.
type Root struct {
	Orchestration *partitions.Orchestration
	DB            storage.BoltDB
	Pins          storage.GenesisPins
	Trust         *types.RootTrustBaseV1
}

// Root writes the stores of a root whose newest committed block has the given timestamp. The certificates of the block carry K's signatures.
func (f *Fixture) Root(stateRoot [32]byte, timestamp uint64, prepare func(*storage.ExecutedBlock, []byte)) Root {
	return f.root(stateRoot, timestamp, prepare, nil)
}

// RootWithProtocol seeds a certified head on a chain with a pinned signing rule.
func (f *Fixture) RootWithProtocol(stateRoot [32]byte, timestamp uint64, tuple func(uint64, [32]byte) q3format.ProtocolConfig) Root {
	return f.root(stateRoot, timestamp, nil, tuple)
}

func (f *Fixture) root(stateRoot [32]byte, timestamp uint64, prepare func(*storage.ExecutedBlock, []byte), tuple func(uint64, [32]byte) q3format.ProtocolConfig) Root {
	t := f.T
	t.Helper()
	pdr := *f.RC.Installed
	pdr.Epoch, pdr.EpochStart = 0, 1
	pdr.PartitionParams[epochtrust.CouplingParam] = "true"
	orch, err := partitions.NewOrchestration(pdr.NetworkID, filepath.Join(t.TempDir(), "orch.db"), logger.New(t), partitions.WithNoSync())
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, orch.Close()) })
	orch.EnableHandoffProfile()
	if pdr.PartitionParams[assignment.QualityProfileParam] != "" {
		orch.EnableGovernedGenesis()
	}
	require.NoError(t, orch.InitGenesisShardConfigs(&pdr))
	require.NoError(t, orch.SetGenesisIdentities(pdr.PartitionID, pdr.ShardID, f.K))
	if a := f.Acknowledged; a != nil {
		c, err := assignment.DecodeCommittedCandidate(a.Preimage)
		require.NoError(t, err)
		digest := sha256.Sum256(a.Preimage)
		provenance, err := assignment.Provenance{RecordID: bytes.Repeat([]byte{0x4c}, 32), CandidateDigest: digest[:], RootEpoch: 2, Kind: c.Kind,
			Preimage: a.Preimage}.Bytes()
		require.NoError(t, err)
		require.NoError(t, orch.InstallDerivedShardConfig(a.Conf, provenance))
		pdr = *a.Conf
	}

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
	parent.BlockData.Round, parent.BlockData.Timestamp = 10, timestamp
	ids, _, err := orch.AcknowledgedIdentities(pdr.PartitionID, pdr.ShardID, pdr.Epoch)
	require.NoError(t, err)
	si, err := storage.NewShardInfo(&pdr, crypto.SHA256, ids)
	require.NoError(t, err)
	root := stateRoot
	// a certified EVM block of shard round 1: a checkpoint descriptor (amended revision 4) names a positive round
	si.TR.Round++
	si.TR.Leader = identityfix.OrderLeader(&pdr, ids, si.AssignmentStart, si.TR.Round)
	si.IR = &types.InputRecord{Version: 1, RoundNumber: si.TR.Round - 1, Epoch: si.TR.Epoch, Hash: root[:], SummaryValue: []byte{},
		BlockHash: bytes.Clone(f.Src.EVMBlockHash), Timestamp: timestamp}
	si.RootHash = root[:]
	si.Reference = rctypes.ShardReference{Round: parent.GetRound(), Time: timestamp, Epoch: parent.BlockData.Epoch} // the head is its own commit certificate's block
	shard := types.PartitionShardID{PartitionID: pdr.PartitionID, ShardID: pdr.ShardID.Key()}
	parent.ShardState.States[shard] = si
	parent.ShardState.Changed = storage.ShardSet{shard: struct{}{}} // the shard is activated in this block, so its commit certifies it
	var nodes []*types.NodeInfo
	for _, id := range f.K {
		nodes = append(nodes, &types.NodeInfo{NodeID: id.RootNodeID, SigKey: id.RootKey, Stake: id.Weight})
	}
	tb, err := quorumweight.NewTrustBase(pdr.NetworkID, nodes, types.WithEpochStart(1))
	require.NoError(t, err)
	for _, id := range f.K {
		require.NoError(t, tb.Sign(id.RootNodeID, f.ByStaking(id.StakingID).RK.Signer))
	}
	var envelope uint64
	if tuple != nil {
		config, err := q3format.ConfigOf(tb, tuple)
		require.NoError(t, err)
		if config.UTB() {
			envelope = config.VoteCodec
		}
		if config.UTBFinal() {
			id := config.Identity()
			require.NoError(t, db.BindSigningRule(id[:]))
		}
	}
	if prepare != nil {
		predecessor, err := tb.Hash(crypto.SHA256)
		require.NoError(t, err)
		prepare(parent, predecessor)
	}
	tree, _, err := parent.ShardState.UnicityTree(crypto.SHA256)
	require.NoError(t, err)
	parent.RootHash = tree.RootHash()
	vote, seal := parent.CommitQc.VoteInfo, parent.CommitQc.LedgerCommitInfo
	vote.RoundNumber, vote.ParentRoundNumber, vote.Timestamp, vote.CurrentRootHash = parent.GetRound(), parent.GetRound()-1, timestamp, parent.RootHash
	seal.RootChainRoundNumber, seal.Timestamp, seal.Hash = parent.GetRound(), timestamp, parent.RootHash
	parent.CommitQc.Envelope = envelope
	f.sign(parent.CommitQc)
	// the commit gives the shard its first certificate, as every activation block's commit does: a committed head never has a shard without one
	_, err = parent.GenerateCertificates(parent.CommitQc, parent.ShardState.Changed)
	require.NoError(t, err)
	parent.BlockData.Qc = &rctypes.QuorumCert{VoteInfo: &rctypes.RoundInfo{Version: 1, RoundNumber: parent.GetRound() - 1, ParentRoundNumber: parent.GetRound() - 2,
		Epoch: vote.Epoch, Timestamp: timestamp, CurrentRootHash: parent.RootHash}, LedgerCommitInfo: &types.UnicitySeal{Version: 1, NetworkID: pdr.NetworkID}}
	parent.BlockData.Qc.Envelope = envelope
	f.sign(parent.BlockData.Qc)
	require.NoError(t, db.WriteBlock(parent, true))
	return Root{Orchestration: orch, DB: db, Pins: genesisPins, Trust: tb}
}

// sign puts the signatures of K on a certificate.
func (f *Fixture) sign(qc *rctypes.QuorumCert) {
	t := f.T
	t.Helper()
	var err error
	qc.LedgerCommitInfo.PreviousHash, err = qc.VoteInfo.Hash(crypto.SHA256)
	require.NoError(t, err)
	message, err := qc.LedgerCommitInfo.SigBytes()
	require.NoError(t, err)
	qc.Signatures = map[string]hex.Bytes{}
	for _, id := range f.K {
		qc.Signatures[id.RootNodeID], err = f.ByStaking(id.StakingID).RK.Signer.SignBytes(message)
		require.NoError(t, err)
	}
}

// Executor opens a real block store over the authenticated input the fixture certifies.
func (f *Fixture) Executor(stateRoot [32]byte, prepare func(*storage.ExecutedBlock, []byte)) (*storage.BlockStore, *storage.ExecutedBlock) {
	t := f.T
	t.Helper()
	r := f.Root(stateRoot, 950, prepare)
	f.Orchestration = r.Orchestration
	store := f.Open(r)
	parent, err := store.Block(10)
	require.NoError(t, err)
	return store, parent
}

// Open opens the block store of a root with the collaborators that a root node sets at startup, also after a restart. Only the epoch of K gets its
// authority.
func (f *Fixture) Open(r Root) *storage.BlockStore {
	t := f.T
	t.Helper()
	store, err := storage.New(crypto.SHA256, r.DB, r.Orchestration, logger.New(t), r.Pins, storage.ProfileHandoff)
	require.NoError(t, err)
	if epoch, _ := store.CommittedPosition(); epoch == r.Trust.GetEpoch() {
		require.NoError(t, store.ConfigureHandoffAuthority(r.Trust))
		require.NoError(t, store.EnableV3Freeze(q3active.FreezeRules{Config: f.BC.Config}))
	}
	// the request history a root judges the successor's request authority at H with, as a root node sets it at startup
	protocol, err := q3format.ConfigOf(r.Trust, func(network uint64, genesis [32]byte) q3format.ProtocolConfig {
		c := f.BC.Config // the fixture's tuple, over this root's genesis
		c.Network, c.Genesis = network, genesis
		return c
	})
	require.NoError(t, err)
	rt, err := q3active.New(q3active.Config{DB: memorydb.New(), Genesis: r.Trust, Protocol: protocol})
	require.NoError(t, err)
	requests, err := rt.RequestHistory(q3active.RequestHistoryConfig{Candidates: store, HashAlg: crypto.SHA256, Network: Network, Version: 1,
		GenesisIdentities: r.Orchestration.AcknowledgedIdentities,
		Anchor: func(p types.PartitionID, s types.ShardID) (*types.PartitionDescriptionRecord, error) {
			return r.Orchestration.ShardConfigByEpoch(p, s, 0)
		}})
	require.NoError(t, err)
	store.SetSuccessorRequestHistory(requests)
	return store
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
