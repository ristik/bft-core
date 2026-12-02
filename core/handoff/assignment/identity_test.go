package assignment

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
	epochtrust "github.com/unicitynetwork/bft-core/core/epoch/trust"
)

func TestARecordCannotCommitMoreWeightThanItsRawWeight(t *testing.T) {
	i := Identity{StakingID: bytes.Repeat([]byte{0}, StakingIDLen), RootNodeID: "r", EVMNodeID: "e", RootKey: bytes.Repeat([]byte{2}, epochtrust.KeyLen), EVMKey: bytes.Repeat([]byte{3}, epochtrust.KeyLen),
		Weight: 5, RawWeight: 5, OperatorPayee: bytes.Repeat([]byte{1}, PayeeLen), ExposureDigest: bytes.Repeat([]byte{1}, DigestLen)}
	require.NoError(t, i.valid())
	i.RawWeight = 4
	require.ErrorIs(t, i.valid(), ErrIdentity, "q above x")
}
