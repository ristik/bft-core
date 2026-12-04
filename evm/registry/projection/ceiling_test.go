package b1state

import (
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/epoch/rules/backoff"
	epochtrust "github.com/unicitynetwork/bft-core/core/epoch/trust"
	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
)

// The generic EVM assignment limit is a native resource bound (256, owner §49) and no longer follows the B1 registry; a B1-enabled deployment
// guards its own, equal to the registry's member ceiling (a gas bound that stays 16).
func TestTheB1GuardIsTheRegistryCeiling(t *testing.T) {
	require.Equal(t, MaxMembers, assignment.B1MaxValidators)
	require.Greater(t, epochtrust.MaxValidators, MaxMembers)
	require.LessOrEqual(t, ElectMaxCommittee, MaxMembers)
	require.LessOrEqual(t, backoff.MaxCommittee, MaxMembers) // no root derives a larger successor from the registry
}
