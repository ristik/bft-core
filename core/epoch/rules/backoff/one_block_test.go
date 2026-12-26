package backoff

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
)

// The block that orders the handoff of a registry result takes the Prepare and the Freeze together. The state after it is the one that two blocks
// give, and no control of the attempt follows.
func TestPrepareAndFreezeInOneBlock(t *testing.T) {
	intent := bytes.Repeat([]byte{7}, 32)
	start := HandoffBackoff{Level: 3, Epoch: 5, Attempt: 2, N: 4, Intent: intent, LastView: 6}
	prepare, freeze := BackoffEvent{Op: "PR", Epoch: 5, Attempt: 2}, BackoffEvent{Op: "FZ", Epoch: 5, Attempt: 2, View: 6}
	frozen := ControlState{Kind: CtlFrozen, Attempt: 2, OrderedRound: 40}
	got, err := ApplyBlock(start, Block{Epoch: 5, Round: 40, Events: []BackoffEvent{prepare, freeze}, ControlAfter: frozen, CommitteeSize: 4})
	require.NoError(t, err)
	require.Equal(t, HandoffBackoff{Level: 3, Epoch: 5, Attempt: 2, N: 4, Intent: intent, LastView: 6, Prepared: true, Settled: true}, got)

	one, err := ApplyBlock(start, Block{Epoch: 5, Round: 40, Events: []BackoffEvent{prepare}, CommitteeSize: 4,
		ControlAfter: ControlState{Kind: CtlPrepared, Attempt: 2, OrderedRound: 40}})
	require.NoError(t, err)
	two, err := ApplyBlock(one, Block{Epoch: 5, Round: 41, Events: []BackoffEvent{freeze}, ControlAfter: frozen, CommitteeSize: 4})
	require.NoError(t, err)
	require.Equal(t, two, got)

	for _, events := range [][]BackoffEvent{{freeze, prepare}, {freeze}, {prepare, prepare, freeze}, {prepare, freeze, freeze},
		{prepare, freeze, {Op: "HV", Intent: intent, View: 7}}, {{Op: "PR", Epoch: 5, Attempt: 3}, freeze}} {
		_, err := ApplyBlock(start, Block{Epoch: 5, Round: 40, Events: events, ControlAfter: frozen, CommitteeSize: 4})
		require.ErrorIs(t, err, ErrBackoffEvent)
	}
}
