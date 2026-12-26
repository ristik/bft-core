package vrschedule

import (
	"crypto"
	"testing"

	"github.com/stretchr/testify/require"
	q3format "github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
)

// The leader's record has exactly the activation round that its own round and the body give.
func TestTheHandoffRecordFollowsItsRound(t *testing.T) {
	f := newRegistryExecutorFixtureOf(t, nil, q3format.Q3ConfigDerived)
	plan, _ := f.planned(t)
	control, evm := f.parent.ShardState.Control, f.parent.ShardState.States[f.shard]
	const round = uint64(100)
	for _, earliest := range []uint64{100, 108, 109, 116} {
		plan.Body.EarliestActivation = earliest
		raw, err := HandoffRecord(plan, control, round, evm, crypto.SHA256)
		require.NoError(t, err)
		r, err := storage.DecodeOrderedHandoffRecord(raw)
		require.NoError(t, err)
		require.Equal(t, max(round+storage.HandoffActivationMarginRounds, earliest), r.ActivationRound)
		require.Equal(t, round, r.OrderedRound)
	}
}
