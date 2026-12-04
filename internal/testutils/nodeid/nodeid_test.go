package nodeid

import (
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/epoch/trust"
)

func TestNamed(t *testing.T) {
	names := []string{"a", "ev-a", "ev-b", "new-e", "old-a", "old-b", "zz-new"}
	for i, name := range names {
		require.NoError(t, trust.CheckNodeID(Named(name)))
		require.Equal(t, name, Name(Named(name)))
		if i > 0 {
			require.Less(t, Named(names[i-1]), Named(name))
		}
	}
}
