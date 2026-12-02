package consensus

import (
	"crypto"
	"fmt"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	epochtrust "github.com/unicitynetwork/bft-core/core/epoch/trust"
	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/partitions"
	"github.com/unicitynetwork/bft-core/core/rootrecords"
	recordcodec "github.com/unicitynetwork/bft-core/core/rootrecords/recordcodec"
	"github.com/unicitynetwork/bft-core/evm/pos/reject"
	"github.com/unicitynetwork/bft-core/evm/pos/state"
	"github.com/unicitynetwork/bft-core/evm/pos/state/evmstatetest"
	"github.com/unicitynetwork/bft-core/evm/registry/admit"
	"github.com/unicitynetwork/bft-core/evm/registry/rootgenesis"
	"github.com/unicitynetwork/bft-core/evm/registry/schema"
	"github.com/unicitynetwork/bft-core/evm/registry/state"
	"github.com/unicitynetwork/bft-core/internal/testutils/logger"
	"github.com/unicitynetwork/bft-core/internal/testutils/vrhandofffix"
	"github.com/unicitynetwork/bft-go-base/types"
)

func TestVRRejectionFromCertifiedParentThroughProposalTrial(t *testing.T) {
	for _, tc := range []struct {
		name        string
		invalidated bool
		prepared    bool
		wantReason  uint8
		wantBitmap  uint16
	}{
		{name: "expired", wantReason: recordcodec.RejExpired, wantBitmap: 0b1010},
		{name: "invalidated before expiry", invalidated: true, wantReason: recordcodec.RejInvalidated},
		{name: "live Prepare", prepared: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			f := vrhandofffix.New(t)
			output := f.Out.State
			progress := output.Output.ExpiresAtProgress
			if tc.invalidated {
				output.Output.State = vrschema.OutInvalidated
				progress = output.Output.ReservedProgress
			}
			pins := vrstate.Pins{Registry: f.Dep.Registry, RegistryCode: f.Dep.RegistryCode, NetworkWord: f.Dep.NetworkWord,
				SealRegistry: [20]byte{0xff, 19: 2}, SealRegistryCode: vrschema.Keccak([]byte("seal code"))}
			world := vrRejectionWorld(t, pins, output, progress)
			cm, parent := vrRejectionManager(t, f, pins, world.Root(), tc.prepared)
			store := cm.blockStore()
			var proofRequests, readyCalls int
			builder, err := posreject.New(posreject.Config{Deployment: store.PosServices().Deployment, VR: &pins,
				Proofs: func(hash [32]byte) evmstate.ProofSource {
					proofRequests++
					if hash == [32]byte(f.Src.EVMBlockHash) {
						return world
					}
					return nil
				},
				Ready: func(id [32]byte) uint16 {
					readyCalls++
					if id == [32]byte(f.R) {
						return 0b1010
					}
					return 0
				},
			})
			require.NoError(t, err)
			cm.SetRejectionProposer(builder)
			child := proposalBlock()
			child.Round = parent.GetRound() + 1
			child.Timestamp = parent.BlockData.Timestamp + 1
			child.Qc = &drctypes.QuorumCert{VoteInfo: &drctypes.RoundInfo{RoundNumber: parent.GetRound(), Epoch: parent.BlockData.Epoch, CurrentRootHash: parent.RootHash}}

			cm.prepareRejection(ctx, parent.BlockData)
			builder.Wait()
			rc, ok, err := store.RejectionParent(parent.GetRound(), child.Round)
			require.NoError(t, err)
			if tc.prepared {
				require.False(t, ok, "a live Prepare has no rejection context even when the EVM output is due")
				require.Zero(t, proofRequests, "the builder was never started")
				require.False(t, cm.orderRejection(ctx, child, parent.GetRound()))
				require.Empty(t, child.Payload.PosControls)
				return
			}
			require.True(t, ok)
			require.Equal(t, storage.EVMParent{StateRoot: world.Root(), BlockHash: [32]byte(f.Src.EVMBlockHash)}, rc.Parent)
			require.Equal(t, f.RC.Predecessor, rc.Predecessor)
			require.Zero(t, rc.Attempt)
			require.Equal(t, 1, proofRequests)
			if tc.invalidated {
				require.Zero(t, readyCalls, "Invalidated does not ask for the local presence bitmap")
			} else {
				require.Equal(t, 1, readyCalls)
			}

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
			want := recordcodec.OutputRejected{ResultID: f.R, Reason: tc.wantReason, ReadyBitmap: tc.wantBitmap}
			require.Equal(t, want.Encode(), control.Data)
			_, err = store.Block(child.Round)
			require.Error(t, err, "the trial does not add the block")
			require.False(t, store.RejectionResolved(parent.GetRound(), f.R))

			_, err = store.Add(child, nil)
			require.NoError(t, err)
			ordered, err := store.Block(child.Round)
			require.NoError(t, err)
			require.True(t, store.RejectionResolved(child.Round, f.R))
			require.Equal(t, "aborted", ordered.ShardState.Control.Phase)
			require.Len(t, ordered.ShardState.Records, 2)
			require.Equal(t, rootrecords.KindOutputRejected, ordered.ShardState.Records[0].Kind)
			require.Equal(t, want.Encode(), ordered.ShardState.Records[0].Data)
			require.Equal(t, rootrecords.KindSessionClosed, ordered.ShardState.Records[1].Kind)
		})
	}
}

func vrRejectionWorld(t *testing.T, pins vrstate.Pins, output vradmit.OutputState, progress uint64) *evmstatetest.World {
	t.Helper()
	limitWord, err := output.Limits.Word()
	require.NoError(t, err)
	statusWord, err := output.Status.Word()
	require.NoError(t, err)
	words, err := output.Output.Words()
	require.NoError(t, err)
	slots := map[[32]byte][32]byte{
		vrschema.VRSlot(vrschema.SlotNetwork): output.Network, vrschema.VRSlot(vrschema.SlotOpenOutput): output.OpenOutput,
		vrschema.VRSlot(vrschema.SlotLastAcked): output.LastAcked, vrschema.VRSlot(vrschema.SlotCommitteeLimits): limitWord,
		vrschema.VRSlot(vrschema.SlotStatus): statusWord,
	}
	for i, w := range words {
		if w != (vrword.Word{}) {
			slots[vrschema.OutputSlot(output.ResultID, uint64(i))] = w
		}
	}
	return evmstatetest.NewWorld(t, evmstatetest.Contract{Addr: pins.Registry, CodeHash: pins.RegistryCode, Storage: slots},
		evmstatetest.Contract{Addr: pins.SealRegistry, CodeHash: pins.SealRegistryCode, Storage: map[[32]byte][32]byte{vrstate.SealProgress: vrword.U64(progress)}})
}

// Seed the committed parent with the EVM state root and reopen it using the ordinary Bolt-backed block store.
func vrRejectionManager(t *testing.T, f *vrhandofffix.Fixture, pins vrstate.Pins, stateRoot [32]byte, prepared bool) (*ConsensusManager, *storage.ExecutedBlock) {
	t.Helper()
	log := logger.New(t)
	pdr := *f.RC.Installed
	pdr.Epoch, pdr.EpochStart = 0, 1
	pdr.PartitionParams = map[string]string{epochtrust.CouplingParam: "true",
		vrstate.ParamValidatorRegistry: fmt.Sprintf("0x%x", pins.Registry), vrstate.ParamValidatorRegistryCodeHash: fmt.Sprintf("0x%x", pins.RegistryCode)}
	orch, err := partitions.NewOrchestration(pdr.NetworkID, filepath.Join(t.TempDir(), "orchestration.db"), log, partitions.WithNoSync())
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, orch.Close()) })
	orch.EnableHandoffProfile()
	require.NoError(t, orch.InitGenesisShardConfigs(&pdr))
	require.NoError(t, orch.SetGenesisIdentities(pdr.PartitionID, pdr.ShardID, f.K))
	db, err := storage.NewBoltStorage(filepath.Join(t.TempDir(), "root.db"), storage.WithNoSync())
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	require.NoError(t, db.SetNetworkProfile(storage.ProfileHandoff))
	genesis, err := rootgenesis.GenesisVR(orch)
	require.NoError(t, err)
	genesisPins := storage.GenesisPins{Registry: genesis}
	parent, err := storage.NewGenesisBlock(orch.NetworkID(), crypto.SHA256, genesisPins, storage.ProfileHandoff)
	require.NoError(t, err)
	parent.BlockData.Round = 10
	parent.BlockData.Timestamp += 10
	si, err := storage.NewShardInfo(&pdr, crypto.SHA256)
	require.NoError(t, err)
	si.IR = &types.InputRecord{Version: 1, RoundNumber: si.TR.Round - 1, Epoch: si.TR.Epoch, Hash: stateRoot[:], BlockHash: f.Src.EVMBlockHash,
		PreviousHash: make([]byte, 32), SummaryValue: []byte{}, Timestamp: parent.BlockData.Timestamp}
	parent.ShardState.States[types.PartitionShardID{PartitionID: pdr.PartitionID, ShardID: pdr.ShardID.Key()}] = si
	control := parent.ShardState.Control
	control.PredecessorBodyID = f.RC.Predecessor[:]
	if prepared {
		previous := control.Digest()
		next := vrword.U64(2)
		control.Phase, control.OrderedRound = "prepared", parent.GetRound()
		control.FrozenParent, control.PreviousDigest = f.Src.EVMBlockHash, previous[:]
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
		Deployment: storage.PosDeployment{RootNetwork: f.Dep.RootNetwork,
			Deployment: assignment.Deployment{NetworkWord: f.Dep.NetworkWord, ChainID: f.Dep.ChainID, Custody: f.Dep.Registry}},
		Authority: noAuthority{},
		Witnesses: store,
		Registry:  &storage.VRServices{Deployment: f.Dep, State: vrstate.Authority{Pins: pins}},
	})
	cm := &ConsensusManager{log: log, pacemaker: &Pacemaker{}, vr: &vrProposalState{opening: store.CommittedVROpening}}
	cm.storeRef.Store(store)
	return cm, parent
}
