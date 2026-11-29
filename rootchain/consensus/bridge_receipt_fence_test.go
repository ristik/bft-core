package consensus

import (
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/bridgereceipts"
	"github.com/unicitynetwork/bft-core/internal/testutils/q3fixture"
	"github.com/unicitynetwork/bft-core/vradmit"
	"github.com/unicitynetwork/bft-core/vrschema"
)

// ristik/bft-core#1355: a verified checkpoint is installed only when its VR schedule starts with the generation's pinned latched bridge
// entry; an empty schedule, a differing tuple for the known rule or a checkpoint without VR state is refused though it authenticates.
func TestACheckpointMustCarryTheGenerationsBridgeActivation(t *testing.T) {
	pins := bridgereceipts.Pins{ReleaseDigest: vrschema.Word{0x55}, TableDigest: vrschema.Word{0x66}}
	vr := func(sched ...vrschema.Activation) []byte {
		raw, err := vradmit.RootState{Backoff: vrschema.HandoffBackoff{Epoch: 1, N: 4, Intent: make([]byte, 32)}, Schedule: sched}.Encode()
		require.NoError(t, err)
		return raw
	}
	good := q3fixture.New(t, q3fixture.Options{ControlVR: vr(pins.Activation())}).Snapshot
	require.NoError(t, CheckpointBridgeBinding(pins, good))
	next := vrschema.Activation{RuleID: vrschema.RuleID("noop-test-v1"), RootEpoch: 5, State: vrschema.ActActive, ChangeID: 2}
	require.NoError(t, CheckpointBridgeBinding(pins, q3fixture.New(t, q3fixture.Options{ControlVR: vr(pins.Activation(), next)}).Snapshot))
	wrong := pins.Activation()
	wrong.ReleaseDigest = vrschema.Word{0x99}
	for name, raw := range map[string][]byte{"empty": vr(), "differing tuple": vr(wrong), "governance first": vr(next)} {
		require.Error(t, CheckpointBridgeBinding(pins, q3fixture.New(t, q3fixture.Options{ControlVR: raw}).Snapshot), name)
	}
	require.Error(t, CheckpointBridgeBinding(pins, nil), "no checkpoint state")
}
