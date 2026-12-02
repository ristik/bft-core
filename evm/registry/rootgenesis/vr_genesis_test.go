package rootgenesis_test

import (
	"crypto"
	"maps"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/epoch/rules"
	"github.com/unicitynetwork/bft-core/core/epoch/rules/fence"
	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	epochtrust "github.com/unicitynetwork/bft-core/core/epoch/trust"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/evm/registry/rootgenesis"
	"github.com/unicitynetwork/bft-core/evm/registry/schema"
	"github.com/unicitynetwork/bft-core/evm/registry/state"
	"github.com/unicitynetwork/bft-core/internal/testutils/logger"
	"github.com/unicitynetwork/bft-go-base/types"
)

type genesisOrchestration struct {
	storage.Orchestration
	read func(uint64) (map[types.PartitionShardID]*types.PartitionDescriptionRecord, error)
}

func (genesisOrchestration) NetworkID() types.NetworkID { return 5 }

func (o genesisOrchestration) ShardConfigs(round uint64) (map[types.PartitionShardID]*types.PartitionDescriptionRecord, error) {
	return o.read(round)
}

// VT-14: a VR generation's roots start in VR mode from the genesis configurations alone. The coupled EVM shard configuration pins VR
// (validator_registry, validator_registry_code_hash), so the genesis control state carries the genesis VR root state with N = the genesis
// committee; a genesis that pins no VR is exactly the P85 genesis.
func vrGenesisConfs(pins map[string]string, coupled bool, validators int) func(uint64) (map[types.PartitionShardID]*types.PartitionDescriptionRecord, error) {
	params := map[string]string{"chain_id": "3"}
	for k, v := range pins {
		params[k] = v
	}
	if coupled {
		params[epochtrust.CouplingParam] = "true"
	}
	var infos []*types.NodeInfo
	for i := 0; i < validators; i++ {
		infos = append(infos, &types.NodeInfo{NodeID: string(rune('a' + i)), Stake: 1})
	}
	conf := &types.PartitionDescriptionRecord{Version: 1, NetworkID: 5, PartitionID: 8, PartitionTypeID: epochtrust.EVMPartitionTypeID, PartitionParams: params,
		Validators: infos}
	return func(uint64) (map[types.PartitionShardID]*types.PartitionDescriptionRecord, error) {
		return map[types.PartitionShardID]*types.PartitionDescriptionRecord{{PartitionID: 8, ShardID: types.ShardID{}.Key()}: conf}, nil
	}
}

func TestHandoffExpiryGenesisSchedule(t *testing.T) {
	const pin = "genesis_freeze_commit_expiry_release_digest"
	params := maps.Clone(vrPins)
	params[pin] = "0x" + strings.Repeat("cd", 32)
	orch := genesisOrchestration{read: vrGenesisConfs(params, true, 4)}
	b, err := newVRGenesisBlock(orch, crypto.SHA256, storage.ProfileHandoff)
	require.NoError(t, err)
	state, err := rootregistry.DecodeRootState(b.ShardState.Control.VR)
	require.NoError(t, err)
	require.Len(t, state.Schedule, 1)
	rule := vrschema.RuleID(vrrules.FreezeCommitExpiryRule)
	require.True(t, rules.RuleRequired(rules.Effective(state.Schedule), rule, 1))
	require.True(t, vrrules.Known().Has(rule))
	require.Equal(t, rules.ActLatched, state.Schedule[0].State)
	require.EqualValues(t, 0, state.Schedule[0].ChangeID)
	// it is the genesis run the governance capacity leaves out, so VR's 64 governance schedules all fit (astra review of #1398, P1)
	require.Equal(t, 1, rootregistry.GenesisActivations(state.Schedule))
	require.LessOrEqual(t, rootregistry.GenesisActivations(state.Schedule), rootregistry.MaxGenesisActivations)
	legacy, err := newVRGenesisBlock(genesisOrchestration{read: vrGenesisConfs(vrPins, true, 4)}, crypto.SHA256, storage.ProfileHandoff)
	require.NoError(t, err)
	require.NotEqual(t, legacy.RootHash, b.RootHash)

	for _, invalid := range []string{"", "abc", strings.Repeat("0", 64)} {
		params[pin] = invalid
		_, err = rootgenesis.GenesisVR(genesisOrchestration{read: vrGenesisConfs(params, true, 4)})
		require.ErrorIs(t, err, storage.ErrNetworkProfile)
	}
}

var vrPins = map[string]string{vrstate.ParamValidatorRegistry: "0xff00000000000000000000000000000000000003",
	vrstate.ParamValidatorRegistryCodeHash: "0x19094777cb74c783f82392439d1f6c79fe62b6b57c2915790f00a9e16ee490e9"}

func TestAVRGenesisStartsInVRMode(t *testing.T) {
	orch := genesisOrchestration{read: vrGenesisConfs(vrPins, true, 4)}
	image, err := rootgenesis.GenesisVR(orch)
	require.NoError(t, err)
	pins := storage.GenesisPins{Registry: image}
	b, err := storage.NewGenesisBlock(orch.NetworkID(), crypto.SHA256, pins, storage.ProfileHandoff)
	require.NoError(t, err)
	want, err := rootregistry.GenesisRootState(1, 4).Encode()
	require.NoError(t, err)
	require.Equal(t, want, b.ShardState.Control.VR)
	st, err := rootregistry.DecodeRootState(b.ShardState.Control.VR)
	require.NoError(t, err)
	require.EqualValues(t, 4, st.Backoff.N)
	require.EqualValues(t, 1, st.Backoff.Epoch)

	db, err := storage.NewBoltStorage(filepath.Join(t.TempDir(), "root.db"), storage.WithNoSync())
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	store, err := storage.New(crypto.SHA256, db, orch, logger.New(t), pins, storage.ProfileHandoff)
	require.NoError(t, err)
	stored, err := store.Block(rctypes.GenesisRootRound)
	require.NoError(t, err)
	require.Equal(t, want, stored.ShardState.Control.VR)
	require.Equal(t, b.RootHash, stored.RootHash)
	require.Equal(t, b.CommitQc, stored.CommitQc)

	// the VR slot is committed: the genesis root differs from a P85 genesis of the same network
	p85, err := newVRGenesisBlock(genesisOrchestration{read: vrGenesisConfs(nil, true, 4)}, crypto.SHA256, storage.ProfileHandoff)
	require.NoError(t, err)
	require.Nil(t, p85.ShardState.Control.VR)
	require.NotEqual(t, p85.RootHash, b.RootHash)
	plain, err := storage.NewGenesisBlock(5, crypto.SHA256, storage.GenesisPins{}, storage.ProfileHandoff)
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
		_, err := newVRGenesisBlock(genesisOrchestration{read: confs}, crypto.SHA256, storage.ProfileHandoff)
		require.ErrorIs(t, err, storage.ErrNetworkProfile, name)
	}
	// the legacy profile has no control state; it never reads the configurations
	_, err := newVRGenesisBlock(genesisOrchestration{read: vrGenesisConfs(vrPins, false, 4)}, crypto.SHA256, storage.ProfileLegacy)
	require.NoError(t, err)
}

// newVRGenesisBlock starts the root from the same validated registry state as the CLI.
func newVRGenesisBlock(orchestration storage.Orchestration, hash crypto.Hash, profile uint64) (*storage.ExecutedBlock, error) {
	pins := storage.GenesisPins{}
	if profile == storage.ProfileHandoff {
		var err error
		pins.Registry, err = rootgenesis.GenesisVR(orchestration)
		if err != nil {
			return nil, err
		}
	}
	return storage.NewGenesisBlock(orchestration.NetworkID(), hash, pins, profile)
}
