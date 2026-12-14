package vrschedule

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/epoch/format"
	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootrecords"
	"github.com/unicitynetwork/bft-core/evm/registry/handoff"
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
// alike. In the acknowledgement block itself the record log already holds the block's Ack (storage's
// TestVRAcknowledgementBlockRefusesAViewOfTheAcknowledgedResult).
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

	// the same for a result the parent's record log resolved (closed by an Abort or a rejection) while VR still shows it Published
	closed := newRegistryExecutorFixtureOver(t, nil, q3format.Q3Config, nil, func(f *vrhandofffix.Fixture, head *storage.ExecutedBlock) {
		head.ShardState.Control.Pos = resolvedLog(t, head.ShardState.Control.Pos, f.Out.State.ResultID)
	})
	err = closed.store.TrialExecute(view(closed), nil)
	require.ErrorIs(t, err, storage.ErrVRControlRefused)
	require.ErrorContains(t, err, "IntentNotDerivable", "the open output's result is one the parent's record log resolved")
}

// resolvedLog is the encoded record log with result added to its resolved set.
func resolvedLog(t *testing.T, raw []byte, result [32]byte) []byte {
	t.Helper()
	log, err := rootrecords.DecodeState(raw)
	require.NoError(t, err)
	require.False(t, log.IsResolved(result))
	log.Resolved = append(log.Resolved, result)
	sortWords(log.Resolved)
	require.True(t, log.IsResolved(result))
	return log.Bytes()
}

func sortWords(ws [][32]byte) {
	for i := 1; i < len(ws); i++ {
		for j := i; j > 0 && bytes.Compare(ws[j-1][:], ws[j][:]) > 0; j-- {
			ws[j-1], ws[j] = ws[j], ws[j-1]
		}
	}
}

// #1659 extended: any result the committed record log has resolved (an Ack, a RecoveryAck, an Abort closure, a rejection) derives no
// intent, judged on the proven result ID before the result's source is needed, identically from a cold cache with a fetch. A record log
// that is missing or does not decode is unavailable, never "unresolved".
func TestAResolvedResultDerivesNoIntent(t *testing.T) {
	f := newRegistryExecutorFixture(t)
	q, on, err := f.store.VRQueryAt(f.parent)
	require.NoError(t, err)
	require.True(t, on)
	output, ok := f.intents.Outputs.At(q.LatestEVMRoot)
	require.True(t, ok)
	r := output.State.ResultID
	with := func(pos []byte) storage.VRIntentQuery {
		c := *q.Control
		c.Pos = pos
		out := q
		out.Control = &c
		return out
	}
	resolved := with(resolvedLog(t, q.Control.Pos, r))

	// a cold root: no cached output (fetched instead) and no source of R
	sources, err := NewSources("")
	require.NoError(t, err)
	fetches := 0
	cold := &Intents{Deployment: f.intents.Deployment, Pins: f.intents.Pins, Config: f.intents.Config, Sources: sources, Outputs: NewOutputs(),
		Fetch: func(_, root [32]byte) (*vrhandoff.Output, error) {
			fetches++
			require.Equal(t, q.LatestEVMRoot, root)
			return output, nil
		}}
	_, _, err = cold.Derive(q)
	require.ErrorIs(t, err, ErrUnavailable, "an unresolved result needs its source")

	for name, p := range map[string]*Intents{"warm": f.intents, "cold": cold} {
		_, ok, err := p.Derive(resolved)
		require.NoError(t, err, name)
		require.False(t, ok, "%s: a resolved result derives no intent, without its source", name)
		_, ok, err = p.Intent(resolved)
		require.NoError(t, err, name)
		require.False(t, ok, name)
		require.True(t, p.IntentAbsent(resolved), name)
	}
	require.NotZero(t, fetches)
	_, ok, err = f.intents.DeriveCached(resolved)
	require.NoError(t, err)
	require.False(t, ok)

	state, err := rootregistry.DecodeRootState(q.Control.VR)
	require.NoError(t, err)
	state.Acknowledged = r
	ackedVR, err := state.Encode()
	require.NoError(t, err)
	for name, pos := range map[string][]byte{"missing": nil, "malformed": {0xff, 0x00}} {
		bad := with(pos)
		_, _, err := f.intents.Derive(bad)
		require.ErrorIs(t, err, storage.ErrVRUnavailable, "a %s record log", name)
		require.False(t, f.intents.IntentAbsent(bad), "a %s record log proves nothing", name)
		// nor does a matching acknowledgement make a bad log resolved
		c := *bad.Control
		c.VR = ackedVR
		bad.Control = &c
		resolved, err := bad.ResultResolved(r)
		require.ErrorIs(t, err, storage.ErrVRUnavailable, "a %s record log beside a matching acknowledgement", name)
		require.False(t, resolved)
		_, _, err = f.intents.Derive(bad)
		require.ErrorIs(t, err, storage.ErrVRUnavailable)
		require.False(t, f.intents.IntentAbsent(bad), "a %s record log beside a matching acknowledgement proves nothing", name)
	}
}
