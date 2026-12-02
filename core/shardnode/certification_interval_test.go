package shardnode

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-go-base/types"
)

func TestCertificationIntervalLearnsEachAuthorizationUnderItsRole(t *testing.T) {
	const wait = time.Second + 100*time.Microsecond
	start := time.Now()
	parent, next := [32]byte{1}, [32]byte{2}
	tracker := &certificationInterval{wait: wait}
	require.Equal(t, start.Add(wait), tracker.deadline(parent, 1, start))

	later := start.Add(time.Hour)
	require.Equal(t, start.Add(wait), tracker.deadline(parent, 1, later), "redelivery keeps the first observation")
	require.Equal(t, later.Add(wait), tracker.deadline(next, 1, later), "the next parent was learned late")
	require.Equal(t, later.Add(wait), tracker.deadline(parent, 2, later), "the new role starts a fresh wait")

	restarted := &certificationInterval{wait: wait}
	require.Equal(t, later.Add(wait), restarted.deadline(parent, 1, later), "the restarted process has no earlier observation")
}

func TestCertificationIntervalIgnoresCertificateWallTime(t *testing.T) {
	wait, err := certificationWait(time.Second, 5*time.Second)
	require.NoError(t, err)
	require.Equal(t, time.Second+100*time.Microsecond, wait)

	now := time.Now()
	tracker := &certificationInterval{wait: wait}
	for _, stamp := range []uint64{1, uint64(now.AddDate(100, 0, 0).Unix())} {
		uc := &types.UnicityCertificate{
			InputRecord: &types.InputRecord{Version: 1},
			UnicitySeal: &types.UnicitySeal{Version: 1, Timestamp: stamp},
		}
		id, err := configuredPairIdentity(uc, &certification.TechnicalRecord{Round: 1})
		require.NoError(t, err)
		deadline := tracker.deadline(id, 1, now)
		require.NotEqual(t, deadline.Round(0), deadline, "the deadline retains Go's monotonic clock reading")
		require.Equal(t, 100*time.Microsecond, deadline.Sub(now.Add(time.Second)))
		require.Equal(t, time.Duration(0), deadline.Sub(now.Add(wait)))
	}
}

func TestCertificationIntervalWaitEndsWhenAuthorizationIsSuperseded(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	r := &Round{}
	require.ErrorIs(t, r.waitToCertify(ctx, nil, time.Now().Add(time.Hour)), context.Canceled)

	r.watchSupersession = func(_ *types.UnicityCertificate, supersede func()) func() {
		supersede()
		return func() {}
	}
	require.ErrorIs(t, r.waitToCertify(t.Context(), nil, time.Now().Add(time.Hour)), errAwaitSuperseded)
}
