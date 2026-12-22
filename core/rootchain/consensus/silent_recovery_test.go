package consensus

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/internal/testutils/observability"
)

func TestSilentRecoveryTiming(t *testing.T) {
	ctx := t.Context()
	pm, err := NewPacemaker(450*time.Millisecond, 10*time.Second, observability.Default(t))
	require.NoError(t, err)
	defer pm.Stop()
	pm.Reset(ctx, 5, nil, nil)
	q := NewDummyQuorum(11, 5)
	// A minority cannot cause a jump. Normal votes still reach quorum.
	high, err := newQuorumCertificate(t, NewDummyVoteInfo(5, []byte{0, 1, 2, 3}), nil)
	require.NoError(t, err)
	for i := range 5 {
		tc, err := pm.RegisterTimeoutVote(ctx, NewDummyTimeoutVote(high, 6, fmt.Sprintf("early%d", i)), q)
		require.NoError(t, err)
		require.Nil(t, tc)
	}
	require.NotEqual(t, uint32(pmsRoundTimeout), pm.status.Load())
	for i := range 11 {
		_, _, err := pm.RegisterVote(NewDummyVote(t, fmt.Sprintf("root%d", i), 6, []byte{2, 2, 2, 2}), q)
		require.NoError(t, err)
	}
	first := pm.RoundQC()
	require.NotNil(t, first)
	require.Len(t, first.Signatures, 11)
	// The collector includes a matching vote received after quorum but before
	// maturity, without mutating the snapshot already returned.
	qc, mature, err := pm.RegisterVote(NewDummyVote(t, "distant", 6, []byte{2, 2, 2, 2}), q)
	require.NoError(t, err)
	require.False(t, mature)
	require.Len(t, first.Signatures, 11)
	require.Contains(t, qc.Signatures, "distant")
	require.Contains(t, pm.RoundQC().Signatures, "distant")
}
