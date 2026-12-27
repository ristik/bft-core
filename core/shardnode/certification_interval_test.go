package shardnode

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-go-base/types"
)

func TestCertificationIntervalAcrossHandover(t *testing.T) {
	wait, err := certificationWait(8*time.Second, 18*time.Second)
	require.NoError(t, err)
	start := time.Now()
	parent := &types.InputRecord{RoundNumber: 34, BlockHash: []byte{1}, Hash: []byte{3}}
	old := &types.UnicityCertificate{InputRecord: parent, UnicitySeal: &types.UnicitySeal{Epoch: 1, RootChainRoundNumber: 100}}
	repeat := &types.UnicityCertificate{InputRecord: parent, UnicitySeal: &types.UnicitySeal{Epoch: 2, RootChainRoundNumber: 108}}
	tracker := &certificationInterval{wait: wait}
	role := &tokenRole{}
	role.active.Store(true)
	role.token.Store(3)
	round := &Round{certificationInterval: tracker}
	round.SetRole(role)
	require.True(t, round.takeLease())
	tracker.deadline(executionParentOf(old.InputRecord), start)
	role.token.Store(5)
	require.True(t, round.leaseLost(), "the old role can no longer sign")
	require.True(t, round.takeLease())
	afterSwitch := start.Add(7 * time.Second)
	deadline := tracker.hold(executionParentOf(repeat.InputRecord), afterSwitch)
	require.Equal(t, time.Second+800*time.Microsecond, deadline.Sub(afterSwitch))
	require.Equal(t, deadline, tracker.hold(executionParentOf(repeat.InputRecord), start.Add(10*time.Second)))
}

func TestCertificationIntervalLearnsEachParent(t *testing.T) {
	const wait = time.Second + 100*time.Microsecond
	start := time.Now()
	parent := executionParentOf(&types.InputRecord{BlockHash: []byte{1}, Hash: []byte{3}})
	next := executionParentOf(&types.InputRecord{BlockHash: []byte{2}, Hash: []byte{3}})
	tracker := &certificationInterval{wait: wait}
	require.Equal(t, start.Add(wait), tracker.deadline(parent, start))

	later := start.Add(time.Hour)
	require.Equal(t, start.Add(wait), tracker.deadline(parent, later), "redelivery keeps the first observation")
	require.Equal(t, later.Add(wait), tracker.deadline(next, later), "the next parent was learned late")

	restarted := &certificationInterval{wait: wait}
	require.Equal(t, later.Add(wait), restarted.deadline(parent, later), "the restarted process has no earlier observation")
}

func TestCertificationIntervalRetainsDeadlineAcrossRepeats(t *testing.T) {
	start := time.Now()
	for _, blockHash := range [][]byte{nil, {1}} {
		tracker := &certificationInterval{wait: time.Second}
		ir := &types.InputRecord{RoundNumber: 8, BlockHash: blockHash, Hash: []byte{5}}
		first := &types.UnicityCertificate{InputRecord: ir, UnicitySeal: &types.UnicitySeal{RootChainRoundNumber: 20}}
		repeat := &types.UnicityCertificate{InputRecord: ir, UnicitySeal: &types.UnicitySeal{RootChainRoundNumber: 32}}
		parent := executionParentOf(first.InputRecord)
		tracker.deadline(parent, start)
		deadline := tracker.hold(parent, start.Add(100*time.Millisecond))
		require.Equal(t, start.Add(time.Second), deadline)
		for i := range tracker.keys {
			other := executionParentOf(&types.InputRecord{BlockHash: []byte{2, byte(i)}})
			tracker.deadline(other, start.Add(time.Second))
		}
		later := start.Add(3 * time.Second)
		require.Equal(t, deadline, tracker.hold(executionParentOf(repeat.InputRecord), later))
	}
}

func TestCertificationIntervalReservesT2Headroom(t *testing.T) {
	const rootRate = 900 * time.Millisecond
	require.ErrorContains(t, CheckCertifiedBlockInterval(time.Second, 0, 1100*time.Millisecond, rootRate), "delivery and request collection")
	const build = 750 * time.Millisecond
	require.NoError(t, CheckBlockInterval(build, 3400*time.Millisecond, rootRate))
	require.ErrorContains(t, CheckCertifiedBlockInterval(500*time.Millisecond, build, 3400*time.Millisecond, rootRate), "delivery and request collection")
	require.NoError(t, CheckCertifiedBlockInterval(500*time.Millisecond, build, 3550*time.Millisecond, rootRate))
	require.NoError(t, CheckCertifiedBlockInterval(0, 0, time.Second, rootRate))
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
		deadline := tracker.deadline(executionParentOf(uc.InputRecord), now)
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
