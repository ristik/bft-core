package consensus

import (
	"testing"

	"github.com/stretchr/testify/require"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	"github.com/unicitynetwork/bft-core/core/epoch/rules"
	backoff "github.com/unicitynetwork/bft-core/core/epoch/rules/backoff"
	vrrules "github.com/unicitynetwork/bft-core/core/epoch/rules/fence"
	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	testlogger "github.com/unicitynetwork/bft-core/internal/testutils/logger"
	"github.com/unicitynetwork/bft-core/internal/testutils/q3fixture"
)

// ristik/bft-core#1355: a verified checkpoint is installed only when its VR schedule starts with the generation's pinned latched bridge
// entry; an empty schedule, a differing tuple for the known rule or a checkpoint without VR state is refused though it authenticates.
func TestACheckpointMustCarryTheGenerationsBridgeActivation(t *testing.T) {
	pinned := rules.Activation{RuleID: rules.RuleID(vrrules.BridgeReceiptRuleName), ReleaseDigest: vrword.Word{0x55}, RootEpoch: 1, State: rules.ActLatched, ChangeID: 1}
	vr := func(sched ...rules.Activation) []byte {
		raw, err := rootregistry.RootState{Backoff: backoff.HandoffBackoff{Epoch: 1, N: 4, Intent: make([]byte, 32)}, Schedule: sched}.Encode()
		require.NoError(t, err)
		return raw
	}
	good := q3fixture.New(t, q3fixture.Options{ControlVR: vr(pinned)}).Snapshot
	require.NoError(t, CheckpointBridgeBinding(pinned, good))
	next := rules.Activation{RuleID: rules.RuleID("noop-test-v1"), RootEpoch: 5, State: rules.ActActive, ChangeID: 2}
	require.NoError(t, CheckpointBridgeBinding(pinned, q3fixture.New(t, q3fixture.Options{ControlVR: vr(pinned, next)}).Snapshot))
	wrong := pinned
	wrong.ReleaseDigest = vrword.Word{0x99}
	for name, raw := range map[string][]byte{"empty": vr(), "differing tuple": vr(wrong), "governance first": vr(next)} {
		require.Error(t, CheckpointBridgeBinding(pinned, q3fixture.New(t, q3fixture.Options{ControlVR: raw}).Snapshot), name)
	}
	require.Error(t, CheckpointBridgeBinding(pinned, nil), "no checkpoint state")
}

// ristik/bft-core#1355: the in-process switch fence does not pass an epoch on missing evidence. A root history without a committed schedule
// (here a store outside the handoff profile) is refused when the generation pins the rule, and fenced as before when it pins none.
func TestTheSwitchFenceRefusesAMissingScheduleWhenTheRuleIsPinned(t *testing.T) {
	pinned := rules.Activation{RuleID: rules.RuleID(vrrules.BridgeReceiptRuleName), ReleaseDigest: vrword.Word{0x55}, RootEpoch: 1, State: rules.ActLatched, ChangeID: 1}
	manager := func(pinned *rules.Activation) *ConsensusManager {
		x := &ConsensusManager{genesis: storage.GenesisPins{Bridge: pinned}, log: testlogger.New(t)}
		x.storeRef.Store(&storage.BlockStore{})
		return x
	}
	_, _, ok, err := manager(nil).blockStore().CommittedSchedule()
	require.NoError(t, err)
	require.False(t, ok, "the fixture store has no committed schedule")
	activation := pinned
	err = manager(&activation).upgradeFence(2)
	require.ErrorIs(t, err, rules.ErrBridgeProfile)
	require.NoError(t, manager(nil).upgradeFence(2), "an unpinned generation without a schedule is not fenced")
}
