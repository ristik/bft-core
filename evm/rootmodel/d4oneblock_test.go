package evmroot

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// In every tree of certified blocks at most one handoff is committed, the EVM block it names is final before the block gets its certificate, and
// the EVM shard stays at that block. Each rule is needed.
func TestD4OneBlockHandoffExhaustively(t *testing.T) {
	rounds := 8
	if testing.Short() {
		rounds = 6
	}
	got, err := ExploreD4OneBlock(rounds, D4OneBlockRules{Idle: true, Committed: true, Empty: true})
	require.NoError(t, err)
	require.NotZero(t, got.Committed)
	require.NotZero(t, got.Abandoned)
	t.Logf("%d states, %d ends with a committed handoff, %d abandoned handoffs", got.States, got.Committed, got.Abandoned)

	_, err = ExploreD4OneBlock(rounds, D4OneBlockRules{Idle: true, Empty: true})
	require.ErrorContains(t, err, "is not final")
	_, err = ExploreD4OneBlock(rounds, D4OneBlockRules{Idle: true, Committed: true})
	require.ErrorContains(t, err, "moved past")
	_, err = ExploreD4OneBlock(rounds, D4OneBlockRules{Committed: true})
	require.Error(t, err)
}
