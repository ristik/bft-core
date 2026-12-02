package storage_test

import (
	"crypto"
	"maps"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/epoch/rules"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-core/core/rootchain/vrstate"
	"github.com/unicitynetwork/bft-core/evm/assignment"
	"github.com/unicitynetwork/bft-core/evm/registry/admit"
	"github.com/unicitynetwork/bft-core/evm/registry/rules"
	"github.com/unicitynetwork/bft-core/evm/registry/schema"
	"github.com/unicitynetwork/bft-go-base/types"
)

// VT-14: a VR generation's roots start in VR mode from the genesis configurations alone. The coupled EVM shard configuration pins VR
// (validator_registry, validator_registry_code_hash), so the genesis control state carries the genesis VR root state with N = the genesis
// committee; a genesis that pins no VR is exactly the P85 genesis.
func vrGenesisConfs(pins map[string]string, coupled bool, validators int) func(uint64) (map[types.PartitionShardID]*types.PartitionDescriptionRecord, error) {
	params := map[string]string{"chain_id": "3"}
	for k, v := range pins {
		params[k] = v
	}
	if coupled {
		params[evmassign.CouplingParam] = "true"
	}
	var infos []*types.NodeInfo
	for i := 0; i < validators; i++ {
		infos = append(infos, &types.NodeInfo{NodeID: string(rune('a' + i)), Stake: 1})
	}
	conf := &types.PartitionDescriptionRecord{Version: 1, NetworkID: 5, PartitionID: 8, PartitionTypeID: evmassign.EVMPartitionTypeID, PartitionParams: params,
		Validators: infos}
	return func(uint64) (map[types.PartitionShardID]*types.PartitionDescriptionRecord, error) {
		return map[types.PartitionShardID]*types.PartitionDescriptionRecord{{PartitionID: 8, ShardID: types.ShardID{}.Key()}: conf}, nil
	}
}

func TestHandoffExpiryGenesisSchedule(t *testing.T) {
	const pin = "genesis_freeze_commit_expiry_release_digest"
	params := maps.Clone(vrPins)
	params[pin] = "0x" + strings.Repeat("cd", 32)
	orch := storage.NewMockOrchestrationForTest(vrGenesisConfs(params, true, 4), nil)
	b, err := storage.NewGenesisBlockOf(orch, crypto.SHA256, storage.ProfileHandoff)
	require.NoError(t, err)
	state := rootState(t, b)
	require.Len(t, state.Schedule, 1)
	rule := vrschema.RuleID(vrrules.FreezeCommitExpiryRule)
	require.True(t, rules.RuleRequired(rules.Effective(state.Schedule), rule, 1))
	require.True(t, vrrules.Known().Has(rule))
	require.Equal(t, rules.ActLatched, state.Schedule[0].State)
	require.EqualValues(t, 0, state.Schedule[0].ChangeID)
	// it is the genesis run the governance capacity leaves out, so VR's 64 governance schedules all fit (astra review of #1398, P1)
	require.Equal(t, 1, vradmit.GenesisActivations(state.Schedule))
	require.LessOrEqual(t, vradmit.GenesisActivations(state.Schedule), vradmit.MaxGenesisActivations)
	legacy, err := storage.NewGenesisBlockOf(storage.NewMockOrchestrationForTest(vrGenesisConfs(vrPins, true, 4), nil), crypto.SHA256, storage.ProfileHandoff)
	require.NoError(t, err)
	require.NotEqual(t, legacy.RootHash, b.RootHash)

	for _, invalid := range []string{"", "abc", strings.Repeat("0", 64)} {
		params[pin] = invalid
		_, err = storage.GenesisVR(storage.NewMockOrchestrationForTest(vrGenesisConfs(params, true, 4), nil))
		require.ErrorIs(t, err, storage.ErrNetworkProfile)
	}
}

var vrPins = map[string]string{vrstate.ParamValidatorRegistry: "0xff00000000000000000000000000000000000003",
	vrstate.ParamValidatorRegistryCodeHash: "0x19094777cb74c783f82392439d1f6c79fe62b6b57c2915790f00a9e16ee490e9"}

func TestAVRGenesisStartsInVRMode(t *testing.T) {
	orch := storage.NewMockOrchestrationForTest(vrGenesisConfs(vrPins, true, 4), nil)
	b, err := storage.NewGenesisBlockOf(orch, crypto.SHA256, storage.ProfileHandoff)
	require.NoError(t, err)
	want, err := vradmit.GenesisRootState(1, 4).Encode()
	require.NoError(t, err)
	require.Equal(t, want, b.ShardState.Control.VR)
	st, err := vradmit.DecodeRootState(b.ShardState.Control.VR)
	require.NoError(t, err)
	require.EqualValues(t, 4, st.Backoff.N)
	require.EqualValues(t, 1, st.Backoff.Epoch)

	// the VR slot is committed: the genesis root differs from a P85 genesis of the same network
	p85, err := storage.NewGenesisBlockOf(storage.NewMockOrchestrationForTest(vrGenesisConfs(nil, true, 4), nil), crypto.SHA256, storage.ProfileHandoff)
	require.NoError(t, err)
	require.Nil(t, p85.ShardState.Control.VR)
	require.NotEqual(t, p85.RootHash, b.RootHash)
	plain, err := storage.NewGenesisBlock(5, crypto.SHA256, storage.ProfileHandoff)
	require.NoError(t, err)
	require.Equal(t, plain.RootHash, p85.RootHash, "a genesis that pins no VR is exactly the P85 genesis")
}

func TestAVRPinMustBeTheCoupledShardsAndComplete(t *testing.T) {
	for name, confs := range map[string]func(uint64) (map[types.PartitionShardID]*types.PartitionDescriptionRecord, error){
		"not coupled":  vrGenesisConfs(vrPins, false, 4),
		"address only": vrGenesisConfs(map[string]string{vrstate.ParamValidatorRegistry: vrPins[vrstate.ParamValidatorRegistry]}, true, 4),
		"hash only":    vrGenesisConfs(map[string]string{vrstate.ParamValidatorRegistryCodeHash: vrPins[vrstate.ParamValidatorRegistryCodeHash]}, true, 4),
		"17 members":   vrGenesisConfs(vrPins, true, 17),
	} {
		_, err := storage.NewGenesisBlockOf(storage.NewMockOrchestrationForTest(confs, nil), crypto.SHA256, storage.ProfileHandoff)
		require.ErrorIs(t, err, storage.ErrNetworkProfile, name)
	}
	// the legacy profile has no control state; it never reads the configurations
	_, err := storage.NewGenesisBlockOf(storage.NewMockOrchestrationForTest(vrGenesisConfs(vrPins, false, 4), nil), crypto.SHA256, storage.ProfileLegacy)
	require.NoError(t, err)
}
