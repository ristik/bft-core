package posreject

import (
	"testing"

	"github.com/stretchr/testify/require"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	"github.com/unicitynetwork/bft-core/core/handoff/assignment"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-core/core/rootrecords/recordcodec"
	"github.com/unicitynetwork/bft-core/evm/pos/state"
	"github.com/unicitynetwork/bft-core/evm/pos/state/evmstatetest"
	"github.com/unicitynetwork/bft-core/evm/registry/admit"
	"github.com/unicitynetwork/bft-core/evm/registry/schema"
	"github.com/unicitynetwork/bft-core/evm/registry/state"
	"github.com/unicitynetwork/bft-core/internal/testutils/vrhandofffix"
)

func TestRegistryRejectionBuilderUsesTheCertifiedResultAndReadsReadinessOnlyForExpiry(t *testing.T) {
	for _, reason := range []uint8{recordcodec.RejExpired, recordcodec.RejInvalidated} {
		f := vrhandofffix.New(t)
		output := f.Out.State
		progress := output.Output.ExpiresAtProgress
		if reason == recordcodec.RejInvalidated {
			output.Output.State = vrschema.OutInvalidated
			progress = output.Output.ReservedProgress
		}
		pins := vrstate.Pins{Registry: f.Dep.Registry, RegistryCode: f.Dep.RegistryCode, NetworkWord: f.Dep.NetworkWord,
			SealRegistry: [20]byte{0xff, 19: 2}, SealRegistryCode: vrschema.Keccak([]byte("seal code"))}
		world := vrRejectionWorld(t, pins, output, progress)
		var requests, ready int
		dep := storage.PosDeployment{RootNetwork: f.Dep.RootNetwork, Deployment: assignment.Deployment{NetworkWord: f.Dep.NetworkWord,
			ChainID: f.Dep.ChainID, Custody: f.Dep.Registry}}
		parent := storage.EVMParent{StateRoot: world.Root(), BlockHash: [32]byte(f.Src.EVMBlockHash)}
		s, err := New(Config{Deployment: dep, VR: &pins, Proofs: func(hash [32]byte) evmstate.ProofSource {
			requests++
			if hash == parent.BlockHash {
				return world
			}
			return nil
		}, Ready: func(id [32]byte) uint16 {
			ready++
			if id == f.R {
				return 0b1010
			}
			return 0
		}})
		require.NoError(t, err)
		rc := storage.RejectionContext{Parent: parent, Predecessor: f.RC.Predecessor}
		s.Prepare(rc)
		s.Wait()
		p, ok := s.Ready(rc)
		require.True(t, ok)
		require.Equal(t, 1, requests)
		want := recordcodec.OutputRejected{ResultID: f.R, Reason: reason}
		if reason == recordcodec.RejExpired {
			want.ReadyBitmap = 0b1010
			require.Equal(t, 1, ready)
		} else {
			require.Zero(t, ready)
		}
		require.Equal(t, want.Encode(), p.Control.Data)
		require.Equal(t, parent.StateRoot, p.Control.Reject.EVMStateRoot)
		require.Equal(t, parent.BlockHash, p.Control.Reject.EVMBlockHash)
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
