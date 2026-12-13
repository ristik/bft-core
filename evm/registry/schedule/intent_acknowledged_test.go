package vrschedule

import (
	"testing"

	"github.com/stretchr/testify/require"
	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
)

// The root acknowledges a result at the block that certifies the EVM shard's first block of the new configuration, and its Ack and
// Boundary records reach VR only in a later EVM block. In between, the certified EVM state still shows that result as VR's open Published
// output, and with an unchanged committee every candidate check passes. An intent derived there bound the new epoch's attempt with a
// HandoffView; the records then made it underivable, and the next election's intent could not take a view of its own in that attempt.
// The 9050855b1 checkpoint gate stalled at epoch 6 that way. An acknowledged result derives no intent.
func TestAcknowledgedResultDerivesNoIntent(t *testing.T) {
	f := newRegistryExecutorFixture(t)
	q, on, err := f.store.VRQueryAt(f.parent)
	require.NoError(t, err)
	require.True(t, on)
	output, ok := f.intents.Outputs.At(q.LatestEVMRoot)
	require.True(t, ok)
	require.NotNil(t, output)

	_, ok, err = f.intents.Derive(q)
	require.NoError(t, err)
	require.True(t, ok, "the fixture's open output derives an intent while another result is acknowledged")
	require.False(t, f.intents.IntentAbsent(q))

	state, err := rootregistry.DecodeRootState(q.Control.VR)
	require.NoError(t, err)
	require.NotEqual(t, output.State.ResultID, state.Acknowledged)
	state.Acknowledged = output.State.ResultID
	raw, err := state.Encode()
	require.NoError(t, err)
	control := *q.Control
	control.VR = raw
	acked := q
	acked.Control = &control

	_, ok, err = f.intents.Derive(acked)
	require.NoError(t, err)
	require.False(t, ok, "VR's open output is the result the root already acknowledged")
	_, ok, err = f.intents.DeriveCached(acked)
	require.NoError(t, err)
	require.False(t, ok)
	_, ok, err = f.intents.Intent(acked)
	require.NoError(t, err)
	require.False(t, ok, "the executor judges a HandoffView over it as not derivable")
	require.True(t, f.intents.IntentAbsent(acked), "the committed state alone proves that no intent is derivable")
}
