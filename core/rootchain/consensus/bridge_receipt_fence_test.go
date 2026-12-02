package consensus

import (
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/epoch/rules"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-core/evm/assignment"
	"github.com/unicitynetwork/bft-core/evm/bridge/receipts"
	"github.com/unicitynetwork/bft-core/evm/registry/admit"
	"github.com/unicitynetwork/bft-core/evm/registry/schema"
	testlogger "github.com/unicitynetwork/bft-core/internal/testutils/logger"
	"github.com/unicitynetwork/bft-core/internal/testutils/q3fixture"
	"github.com/unicitynetwork/bft-go-base/types"
)

// ristik/bft-core#1355: a verified checkpoint is installed only when its VR schedule starts with the generation's pinned latched bridge
// entry; an empty schedule, a differing tuple for the known rule or a checkpoint without VR state is refused though it authenticates.
func TestACheckpointMustCarryTheGenerationsBridgeActivation(t *testing.T) {
	pins := bridgereceipts.Pins{ReleaseDigest: vrschema.Word{0x55}, TableDigest: vrschema.Word{0x66}}
	vr := func(sched ...rules.Activation) []byte {
		raw, err := vradmit.RootState{Backoff: vrschema.HandoffBackoff{Epoch: 1, N: 4, Intent: make([]byte, 32)}, Schedule: sched}.Encode()
		require.NoError(t, err)
		return raw
	}
	good := q3fixture.New(t, q3fixture.Options{ControlVR: vr(pins.Activation())}).Snapshot
	require.NoError(t, CheckpointBridgeBinding(pins, good))
	next := rules.Activation{RuleID: vrschema.RuleID("noop-test-v1"), RootEpoch: 5, State: rules.ActActive, ChangeID: 2}
	require.NoError(t, CheckpointBridgeBinding(pins, q3fixture.New(t, q3fixture.Options{ControlVR: vr(pins.Activation(), next)}).Snapshot))
	wrong := pins.Activation()
	wrong.ReleaseDigest = vrschema.Word{0x99}
	for name, raw := range map[string][]byte{"empty": vr(), "differing tuple": vr(wrong), "governance first": vr(next)} {
		require.Error(t, CheckpointBridgeBinding(pins, q3fixture.New(t, q3fixture.Options{ControlVR: raw}).Snapshot), name)
	}
	require.Error(t, CheckpointBridgeBinding(pins, nil), "no checkpoint state")
}

// bridgeGenesis is an orchestration whose genesis coupled EVM configuration pins (or does not pin) the bridge-receipt tuple.
type bridgeGenesis struct {
	Orchestration
	params map[string]string
}

func (o bridgeGenesis) ShardConfigs(uint64) (map[types.PartitionShardID]*types.PartitionDescriptionRecord, error) {
	params := map[string]string{"chain_id": "3", evmassign.CouplingParam: "true"}
	for k, v := range o.params {
		params[k] = v
	}
	conf := &types.PartitionDescriptionRecord{Version: 1, NetworkID: 5, PartitionID: 8, PartitionTypeID: evmassign.EVMPartitionTypeID,
		PartitionParams: params, Validators: []*types.NodeInfo{{NodeID: "a", Stake: 1}}}
	return map[types.PartitionShardID]*types.PartitionDescriptionRecord{{PartitionID: 8, ShardID: types.ShardID{}.Key()}: conf}, nil
}

// ristik/bft-core#1355: the in-process switch fence does not pass an epoch on missing evidence. A root history without a committed schedule
// (here a store outside the handoff profile) is refused when the generation pins the rule, and fenced as before when it pins none.
func TestTheSwitchFenceRefusesAMissingScheduleWhenTheRuleIsPinned(t *testing.T) {
	pins := bridgereceipts.Pins{ReleaseDigest: vrschema.Word{0x55}, TableDigest: vrschema.Word{0x66}}
	manager := func(params map[string]string) *ConsensusManager {
		x := &ConsensusManager{orchestration: bridgeGenesis{params: params}, log: testlogger.New(t)}
		x.storeRef.Store(&storage.BlockStore{})
		return x
	}
	_, _, ok, err := manager(nil).blockStore().CommittedSchedule()
	require.NoError(t, err)
	require.False(t, ok, "the fixture store has no committed schedule")
	err = manager(pins.Params()).upgradeFence(2)
	require.ErrorIs(t, err, bridgereceipts.ErrProfile)
	require.NoError(t, manager(nil).upgradeFence(2), "an unpinned generation without a schedule is not fenced")
}
