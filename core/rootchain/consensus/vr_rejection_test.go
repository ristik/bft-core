package consensus

import (
	"crypto"
	"crypto/sha256"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	epochtrust "github.com/unicitynetwork/bft-core/core/epoch/trust"
	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/partitions"
	"github.com/unicitynetwork/bft-core/core/rootrecords"
	recordcodec "github.com/unicitynetwork/bft-core/core/rootrecords/recordcodec"
	"github.com/unicitynetwork/bft-core/internal/testutils/assignmenthistory"
	"github.com/unicitynetwork/bft-core/internal/testutils/logger"
	"github.com/unicitynetwork/bft-go-base/types"
)

func TestVRRejectionFromCertifiedParentThroughProposalTrial(t *testing.T) {
	for _, tc := range []struct {
		name       string
		prepared   bool
		wantReason uint8
		wantBitmap uint16
	}{
		{name: "expired", wantReason: recordcodec.RejExpired, wantBitmap: 0b1010},
		{name: "invalidated before expiry", wantReason: recordcodec.RejInvalidated},
		{name: "live Prepare", prepared: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			want := recordcodec.OutputRejected{ResultID: [32]byte{0x71}, Reason: tc.wantReason, ReadyBitmap: tc.wantBitmap}
			stateRoot, blockHash, predecessor := [32]byte{0x42}, [32]byte{0x43}, [32]byte{0x44}
			dep := rootregistry.Deployment{RootNetwork: 5, NetworkWord: [32]byte{5}, ChainID: vrword.U64(3), Registry: [20]byte{0xff, 19: 3}}
			proof := &testVRRejectionProof{}
			cm, parent := vrRejectionManager(t, dep, stateRoot, blockHash, predecessor, tc.prepared, proof)
			store := cm.blockStore()
			builder := &testVRRejectionBuilder{want: want, deployment: store.PosServices().Deployment}
			cm.SetRejectionProposer(builder)
			child := proposalBlock()
			child.Round = parent.GetRound() + 1
			child.Timestamp = parent.BlockData.Timestamp + 1
			child.Qc = &drctypes.QuorumCert{VoteInfo: &drctypes.RoundInfo{RoundNumber: parent.GetRound(), Epoch: parent.BlockData.Epoch, CurrentRootHash: parent.RootHash}}

			cm.prepareRejection(ctx, parent.BlockData)
			rc, ok, err := store.RejectionParent(parent.GetRound(), child.Round)
			require.NoError(t, err)
			if tc.prepared {
				require.False(t, ok, "a live Prepare has no rejection context even when the EVM output is due")
				require.False(t, builder.prepared, "the builder was never started")
				require.False(t, cm.orderRejection(ctx, child, parent.GetRound()))
				require.Empty(t, child.Payload.PosControls)
				return
			}
			require.True(t, ok)
			require.Equal(t, storage.EVMParent{StateRoot: stateRoot, BlockHash: blockHash}, rc.Parent)
			require.Equal(t, predecessor, rc.Predecessor)
			require.Zero(t, rc.Attempt)
			require.True(t, builder.prepared)
			require.Equal(t, rc, builder.request)

			// The correct candidate on the wrong proposal epoch must fail the real trial and leave the payload alone.
			wrongEpoch := *child
			wrongEpoch.Epoch++
			require.False(t, cm.orderRejection(ctx, &wrongEpoch, parent.GetRound()))
			require.Empty(t, wrongEpoch.Payload.PosControls)
			require.True(t, cm.orderRejection(ctx, child, parent.GetRound()))
			require.Len(t, child.Payload.PosControls, 1)
			control := child.Payload.PosControls[0]
			require.True(t, control.Registry)
			require.Equal(t, child.Epoch, control.OrderingEpoch)
			require.Equal(t, child.Round, control.OrderingRound)
			require.True(t, store.HasWitness(control.WitnessHash))
			require.Equal(t, want.Encode(), control.Data)
			_, err = store.Block(child.Round)
			require.Error(t, err, "the trial does not add the block")
			require.False(t, store.RejectionResolved(parent.GetRound(), want.ResultID))

			_, err = store.Add(child, nil)
			require.NoError(t, err)
			ordered, err := store.Block(child.Round)
			require.NoError(t, err)
			require.True(t, store.RejectionResolved(child.Round, want.ResultID))
			require.Equal(t, want, proof.checked.Record)
			require.Equal(t, "aborted", ordered.ShardState.Control.Phase)
			require.Len(t, ordered.ShardState.Records, 2)
			require.Equal(t, rootrecords.KindOutputRejected, ordered.ShardState.Records[0].Kind)
			require.Equal(t, want.Encode(), ordered.ShardState.Records[0].Data)
			require.Equal(t, rootrecords.KindSessionClosed, ordered.ShardState.Records[1].Kind)
		})
	}
}

type testVRRejectionProof struct {
	storage.VRStateAuthority
	checked storage.VRRejectContext
}

func (a *testVRRejectionProof) VerifyReject(_ []byte, _ [32]byte, c storage.VRRejectContext, _ func() ([]assignment.Identity, []assignment.Identity, error)) (uint64, error) {
	a.checked = c
	return 1_000, nil
}

type testVRRejectionBuilder struct {
	fakeRejections
	prepared   bool
	request    storage.RejectionContext
	want       recordcodec.OutputRejected
	deployment storage.PosDeployment
}

func (p *testVRRejectionBuilder) Prepare(rc storage.RejectionContext) {
	p.prepared, p.request = true, rc
}

func (p *testVRRejectionBuilder) Ready(rc storage.RejectionContext) (storage.PreparedRejection, bool) {
	if !p.prepared || p.request != rc {
		return storage.PreparedRejection{}, false
	}
	witness := []byte("registry rejection proof")
	return storage.PreparedRejection{ResultID: p.want.ResultID, Witness: witness,
			Control: drctypes.PosControl{Registry: true, Network: p.deployment.RootNetwork, ChainID: p.deployment.ChainID, Custody: p.deployment.Custody,
				Op: drctypes.OpRejectResult, Data: p.want.Encode(), WitnessHash: sha256.Sum256(witness), Reject: &drctypes.RejectContext{
					PredecessorBodyID: rc.Predecessor, Attempt: rc.Attempt, EVMBlockHash: rc.Parent.BlockHash, EVMStateRoot: rc.Parent.StateRoot}}},
		true
}

// Seed the committed parent with the EVM state root and reopen it using the ordinary Bolt-backed block store.
func vrRejectionManager(t *testing.T, dep rootregistry.Deployment, stateRoot, blockHash, predecessor [32]byte, prepared bool, proof *testVRRejectionProof) (*ConsensusManager, *storage.ExecutedBlock) {
	t.Helper()
	log := logger.New(t)
	fixture := assignmenthistory.New(t)
	pdr := *fixture.Genesis
	pdr.PartitionParams[epochtrust.CouplingParam] = "true"
	orch, err := partitions.NewOrchestration(pdr.NetworkID, filepath.Join(t.TempDir(), "orchestration.db"), log, partitions.WithNoSync())
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, orch.Close()) })
	orch.EnableHandoffProfile()
	require.NoError(t, orch.InitGenesisShardConfigs(&pdr))
	require.NoError(t, orch.SetGenesisIdentities(pdr.PartitionID, pdr.ShardID, fixture.Identities))
	db, err := storage.NewBoltStorage(filepath.Join(t.TempDir(), "root.db"), storage.WithNoSync())
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	require.NoError(t, db.SetNetworkProfile(storage.ProfileHandoff))
	genesis, err := rootregistry.GenesisRootState(1, uint32(len(pdr.Validators))).Encode()
	require.NoError(t, err)
	genesisPins := storage.GenesisPins{Registry: genesis}
	parent, err := storage.NewGenesisBlock(orch.NetworkID(), crypto.SHA256, genesisPins, storage.ProfileHandoff)
	require.NoError(t, err)
	parent.BlockData.Round = 10
	parent.BlockData.Timestamp += 10
	si, err := storage.NewShardInfo(&pdr, crypto.SHA256, fixture.Identities)
	require.NoError(t, err)
	si.IR = &types.InputRecord{Version: 1, RoundNumber: si.TR.Round - 1, Epoch: si.TR.Epoch, Hash: stateRoot[:], BlockHash: blockHash[:],
		PreviousHash: make([]byte, 32), SummaryValue: []byte{}, Timestamp: parent.BlockData.Timestamp}
	parent.ShardState.States[types.PartitionShardID{PartitionID: pdr.PartitionID, ShardID: pdr.ShardID.Key()}] = si
	control := parent.ShardState.Control
	control.PredecessorBodyID = predecessor[:]
	if prepared {
		previous := control.Digest()
		next := vrword.U64(2)
		control.Phase, control.OrderedRound = "prepared", parent.GetRound()
		control.FrozenParent, control.PreviousDigest = blockHash[:], previous[:]
		control.RecordBytes = (handoffstate.OrderedHandoffRecord{Network: control.Network, Epoch: control.Epoch, Kind: "prepare",
			OrderedRound: control.OrderedRound, ActivationRound: 200, PredecessorBodyID: control.PredecessorBodyID,
			NextBodyID: next[:], FrozenID: make([]byte, 32), SuccessorTRHash: make([]byte, 32)}).Bytes()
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
	store.SetPosServices(&storage.PosServices{
		Deployment: storage.PosDeployment{RootNetwork: dep.RootNetwork,
			Deployment: assignment.Deployment{NetworkWord: dep.NetworkWord, ChainID: dep.ChainID, Custody: dep.Registry}},
		Authority: noAuthority{},
		Witnesses: store,
		Registry:  &storage.VRServices{Deployment: dep, State: proof},
	})
	cm := &ConsensusManager{log: log, pacemaker: &Pacemaker{}, vr: &vrProposalState{opening: store.CommittedVROpening}}
	cm.storeRef.Store(store)
	return cm, parent
}
