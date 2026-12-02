package vrhandofffix

import (
	"testing"

	"github.com/stretchr/testify/require"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	"github.com/unicitynetwork/bft-core/evm/pos/state/evmstatetest"
	"github.com/unicitynetwork/bft-core/evm/registry/admit"
	"github.com/unicitynetwork/bft-core/evm/registry/schema"
	"github.com/unicitynetwork/bft-core/evm/registry/state"
)

// OutputWorld builds the authenticated registry output and SealRegistry progress.
func OutputWorld(t *testing.T, pins vrstate.Pins, output vradmit.OutputState, progress uint64) *evmstatetest.World {
	registry, seal := OutputContracts(t, pins, output, progress)
	return evmstatetest.NewWorld(t, registry, seal)
}

// OutputContracts gives the registry accounts for tests that also prove a holder.
func OutputContracts(t *testing.T, pins vrstate.Pins, output vradmit.OutputState, progress uint64) (evmstatetest.Contract, evmstatetest.Contract) {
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
	return evmstatetest.Contract{Addr: pins.Registry, CodeHash: pins.RegistryCode, Storage: slots},
		evmstatetest.Contract{Addr: pins.SealRegistry, CodeHash: pins.SealRegistryCode, Storage: map[[32]byte][32]byte{vrstate.SealProgress: vrword.U64(progress)}}
}
