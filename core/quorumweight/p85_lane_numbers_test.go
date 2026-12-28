package quorumweight

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// Four and five unit-weight members distinguish the EVM request majority from the root threshold.
func TestUnitWeightQuorums(t *testing.T) {
	for _, c := range []struct{ total, evm, root uint64 }{{4, 3, 3}, {5, 3, 4}} {
		evm, err := MajorityThreshold(c.total)
		require.NoError(t, err)
		require.Equal(t, c.evm, evm, "EVM request quorum of %d unit validators", c.total)
		root, err := Threshold(c.total)
		require.NoError(t, err)
		require.Equal(t, c.root, root, "root quorum of %d unit roots", c.total)
	}
}
