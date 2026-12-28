package cmd

import (
	"fmt"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/stretchr/testify/require"

	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/rootrecords"
	"github.com/unicitynetwork/bft-core/core/rootrecords/recordcodec"
	"github.com/unicitynetwork/bft-core/core/shardnode"
	"github.com/unicitynetwork/bft-core/evm/pos/state/evmstatetest"
	"github.com/unicitynetwork/bft-core/evm/registry/schema"
)

var paceRegistryCode = vrschema.Keccak([]byte("registry code"))

// paceState is the state of a block whose registry holds record, and the block's reference.
func paceState(t *testing.T, number uint64, record vrschema.Parameters) (*evmstatetest.World, shardnode.BlockRef) {
	t.Helper()
	storage := map[[32]byte][32]byte{vrschema.VRSlot(vrschema.SlotNetwork): vrschema.Keccak([]byte("net"))}
	if record.Version != 0 {
		words, err := record.Words()
		require.NoError(t, err)
		for i, slot := range vrschema.ParametersSlots() {
			storage[slot] = words[i]
		}
	}
	world := evmstatetest.NewWorld(t, evmstatetest.Contract{Addr: vrschema.ValidatorRegistry, CodeHash: paceRegistryCode, Storage: storage})
	root, hash := world.Root(), vrschema.Keccak([]byte(fmt.Sprint("block ", number)))
	return world, shardnode.BlockRef{Number: number, Hash: hash[:], StateRoot: root[:]}
}

func readPace(t *testing.T, world *evmstatetest.World, parent shardnode.BlockRef, code [32]byte) (certification.Pace, bool, error) {
	t.Helper()
	client, _ := evmstatetest.ProofRPC(t, world, common.BytesToHash(parent.Hash), func(int32) bool { return true })
	return vrPaceSource(client, vrschema.ValidatorRegistry, code)(t.Context(), parent)
}

func TestPaceSourceProvesTheRecord(t *testing.T) {
	record := vrschema.Parameters{RootRound: 800, EarlyEnd: 500, BlockInterval: 10_000, T2: 18_000, Version: vrschema.ParametersVersion}
	world, parent := paceState(t, 7, record)
	pace, ok, err := readPace(t, world, parent, paceRegistryCode)
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, []uint64{800, 500, 10_000, 18_000}, pace.Millis())

	_, _, err = readPace(t, world, parent, vrschema.Keccak([]byte("another contract")))
	require.ErrorContains(t, err, "code hash")
	other := parent
	other.StateRoot = make([]byte, 32)
	_, _, err = readPace(t, world, other, paceRegistryCode)
	require.Error(t, err, "the proof must open the certified state root")

	world, parent = paceState(t, 7, vrschema.Parameters{})
	_, ok, err = readPace(t, world, parent, paceRegistryCode)
	require.NoError(t, err)
	require.False(t, ok, "a registry without a record")
}

// A block imports up to 32 records of the roots and applies 16. The new values apply to the child of the block that applied the Boundary, whatever
// its place in the batch. A result that was returned changes nothing. The block after the acknowledgement still has the old values, and a repeat
// certificate for it reads the same.
func TestPaceSwitchesAfterTheAppliedBoundary(t *testing.T) {
	const applied = 16
	before := vrschema.Parameters{RootRound: 800, EarlyEnd: 500, BlockInterval: 10_000, T2: 18_000, Version: vrschema.ParametersVersion}
	after := vrschema.Parameters{RootRound: 800, EarlyEnd: 500, BlockInterval: 4_000, T2: 16_000, Version: vrschema.ParametersVersion}
	module := [20]byte{1}
	for _, tc := range []struct{ place, switches int }{{16, 1}, {17, 2}, {32, 2}, {33, 3}} {
		for _, kind := range []uint8{recordcodec.RecAck, recordcodec.RecRecoveryAck} {
			t.Run(fmt.Sprintf("record %d, acknowledgement kind %d", tc.place, kind), func(t *testing.T) {
				vr := vrschema.NewVRModel(module)
				id, err := vr.Queue(rootregistry.KindSetParameters, 160)
				require.NoError(t, err)
				vr.Progress, vr.UCTime = vrschema.DelayRounds, vrschema.DelaySeconds
				require.NoError(t, vr.Execute(id, module, vrschema.StepOK))
				result := vrschema.Keccak([]byte("result"))
				require.NoError(t, vr.ReserveParameters(result, 0, vrschema.MinEpochGap))

				// the roots' log: records that change nothing here, the acknowledgement, its Boundary, and more records
				log := make([]vrschema.LogRecord, tc.place+20)
				for i := range log {
					log[i].Kind = recordcodec.RecPoPMissed
				}
				recovered := kind == recordcodec.RecRecoveryAck
				log[tc.place-2] = vrschema.LogRecord{Kind: kind, ResultID: result, Recovered: recovered}
				log[tc.place-1] = vrschema.LogRecord{Kind: recordcodec.RecBoundary, ResultID: result, Recovered: recovered}

				record := before
				for block := 1; block <= 4; block++ {
					n := min(len(log), rootrecords.MaxImport)
					vr.Import(log[:n]...)
					log = log[n:]
					vr.Apply(applied)
					if vr.Changes[id].State == vrschema.ChActive && record.ChangeID == 0 {
						record = after
						record.ChangeID, record.FirstBlock = id, uint64(block+1) // #nosec G115 -- small
					}
					world, parent := paceState(t, uint64(block), record) // #nosec G115 -- small
					want := before
					if !recovered && block >= tc.switches {
						want = after
					}
					for range 2 { // a certificate and its repeat
						pace, ok, err := readPace(t, world, parent, paceRegistryCode)
						require.NoError(t, err)
						require.True(t, ok)
						require.Equal(t, []uint64{want.RootRound, want.EarlyEnd, want.BlockInterval, want.T2}, pace.Millis(), "child of block %d", block)
					}
				}
				state := uint8(vrschema.ChActive)
				if recovered {
					state = vrschema.ChScheduled
				}
				require.Equal(t, state, vr.Changes[id].State)
				require.Equal(t, uint8(vrschema.HealthHealthy), vr.Health)
			})
		}
	}
}
