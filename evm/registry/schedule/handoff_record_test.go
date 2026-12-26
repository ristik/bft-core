package vrschedule

import (
	"crypto"
	"testing"

	"github.com/stretchr/testify/require"
	q3format "github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
)

// The leader's record has exactly the activation round its own round gives. A body that activates later is not ordered yet.
func TestTheHandoffRecordFollowsItsRound(t *testing.T) {
	f := newRegistryExecutorFixtureOf(t, nil, q3format.Q3ConfigDerived)
	plan, _ := f.planned(t)
	control, evm := f.parent.ShardState.Control, f.parent.ShardState.States[f.shard]
	const round, window = uint64(100), uint64(30)
	activation := round + window + storage.HandoffActivationMarginRounds
	for _, earliest := range []uint64{activation - 5, activation} {
		plan.Body.EarliestActivation = earliest
		raw, err := HandoffRecord(plan, control, round, window, evm, crypto.SHA256)
		require.NoError(t, err)
		r, err := storage.DecodeOrderedHandoffRecord(raw)
		require.NoError(t, err)
		require.Equal(t, activation, r.ActivationRound)
		require.Equal(t, round, r.OrderedRound)
	}
	plan.Body.EarliestActivation = activation + 1
	_, err := HandoffRecord(plan, control, round, window, evm, crypto.SHA256)
	require.ErrorIs(t, err, ErrRecord)
}
