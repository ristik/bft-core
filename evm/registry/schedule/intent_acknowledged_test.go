package vrschedule

import (
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/epoch/format"
	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/internal/testutils/vrhandofffix"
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

// The same rule as a replay rule (control op 5): the executor judges a due HandoffView over VR's open output against the acknowledgement
// encoded in the parent's control. The parent below is the fixture's certified head with one difference, the result its control records as
// acknowledged. With the original acknowledgement the view binds the attempt to the intent; with the open output's own result recorded as
// acknowledged the same block is refused as IntentNotDerivable. Every root replaying the block reads the same parent, so every root decides
// alike. The acknowledgement block itself still reads its parent's encoded acknowledgement (storage's
// TestVRAcknowledgementBlockQueriesTheParentsAcknowledgement); the rule applies from its child on.
func TestAHandoffViewOverAnAcknowledgedResultIsRefused(t *testing.T) {
	original := newRegistryExecutorFixture(t)
	d := original.derive(t, original.parent)
	view := func(f *registryExecutorFixture) *rctypes.BlockData {
		c := rctypes.PosControl{Registry: true, Network: f.Dep.RootNetwork, ChainID: f.Dep.ChainID, Custody: f.Dep.Registry,
			OrderingEpoch: 1, OrderingRound: 11, Op: rctypes.OpHandoffView, View: &rctypes.ViewContext{IntentDigest: d.Digest, View: 1}}
		return vrhandofffix.Child(f.parent, 960, nil, c) // due: openTime(0) = 950, T(0, 0) = 10 s
	}

	bound := original.add(t, view(original))
	b := rootStateOf(t, bound).Backoff
	require.Equal(t, d.Digest[:], []byte(b.Intent), "with the original acknowledgement the view binds the attempt")
	require.EqualValues(t, 1, b.LastView)

	acked := newRegistryExecutorFixtureOver(t, nil, q3format.Q3Config, nil, func(f *vrhandofffix.Fixture, head *storage.ExecutedBlock) {
		state, err := rootregistry.DecodeRootState(head.ShardState.Control.VR)
		require.NoError(t, err)
		require.NotEqual(t, f.Out.State.ResultID, state.Acknowledged)
		state.Acknowledged = f.Out.State.ResultID
		head.ShardState.Control.VR, err = state.Encode()
		require.NoError(t, err)
	})
	require.Equal(t, acked.Out.State.ResultID, rootStateOf(t, acked.parent).Acknowledged)
	err := acked.store.TrialExecute(view(acked), nil)
	require.ErrorIs(t, err, storage.ErrVRControlRefused)
	require.ErrorContains(t, err, "IntentNotDerivable", "the open output's result is the one the parent acknowledged")
}
