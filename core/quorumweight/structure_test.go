package quorumweight_test

import (
	"crypto"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-go-base/types"

	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/quorumweight"
	"github.com/unicitynetwork/bft-core/internal/testutils/messagecases"
)

// A certificate that names an oversized shard is refused by its size, before the shard is compared with the expected one or printed.
func TestVerifyUCRefusesAnOversizedShardFirst(t *testing.T) {
	uc := &types.UnicityCertificate{Version: 1, ShardTreeCertificate: types.ShardTreeCertificate{Version: 1, Shard: messagecases.ShardOfBits(8 * (1 << 20))}}
	start := time.Now()
	err := quorumweight.VerifyUC(uc, nil, crypto.SHA256, 1, types.ShardID{}, nil)
	require.ErrorIs(t, err, certification.ErrStructure)
	require.Less(t, time.Since(start), 5*time.Second, "nothing was formatted")

	uc.ShardTreeCertificate.Shard = messagecases.ShardOfBits(certification.MaxShardIDBits)
	require.NotErrorIs(t, quorumweight.VerifyUC(uc, nil, crypto.SHA256, 1, types.ShardID{}, nil), certification.ErrStructure, "the longest allowed one goes on to the checks")
}
