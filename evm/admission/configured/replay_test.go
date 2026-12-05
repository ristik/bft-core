package configuredadmission

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/epoch/observation"
	"github.com/unicitynetwork/bft-core/core/shardnode"
	"github.com/unicitynetwork/bft-go-base/types"
)

type combinedReplayExecutor struct {
	RecoveryExecutor
	bindingErrors []error
	status        shardnode.Status
	bindings      int
	importRetries int
}

func (e *combinedReplayExecutor) VerifyFetched(context.Context, shardnode.Block, shardnode.RoundParams) (shardnode.Status, error, error) {
	e.bindings++
	if e.bindings <= len(e.bindingErrors) {
		return e.status, nil, e.bindingErrors[e.bindings-1]
	}
	return e.status, nil, nil
}

func (e *combinedReplayExecutor) Verify(context.Context, shardnode.Block, shardnode.RoundParams) (shardnode.Status, error) {
	e.importRetries++
	return shardnode.StatusValid, nil
}

func TestFetchedReplayKeepsBindingAndImportFailureClasses(t *testing.T) {
	fx := newPageFixture(t)
	for _, tc := range []struct {
		name          string
		bindingErrors []error
		status        shardnode.Status
		want          error
		bindings      int
		importRetries int
	}{
		{name: "valid", status: shardnode.StatusValid, bindings: 1},
		{name: "missing source comes back", bindingErrors: []error{shardnode.ErrBlockBindingUnavailable}, status: shardnode.StatusValid, bindings: 2},
		{name: "missing source stays missing", bindingErrors: []error{shardnode.ErrBlockBindingUnavailable, shardnode.ErrBlockBindingUnavailable},
			status: shardnode.StatusInvalid, want: ErrRecoveryUnavailable, bindings: 2},
		{name: "invalid binding", bindingErrors: []error{errors.New("mismatched companion")}, status: shardnode.StatusValid, want: ErrRecoveryInvalid, bindings: 1},
		{name: "execution syncing", status: shardnode.StatusSyncing, bindings: 1, importRetries: 1},
		{name: "execution mismatch", status: shardnode.StatusInvalid, want: ErrRecoveryConflict, bindings: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := &combinedReplayExecutor{RecoveryExecutor: fx.executor(), bindingErrors: tc.bindingErrors, status: tc.status}
			r := fx.recovery(nil, e)
			r.Limits.Retries = 1
			_, _, err := r.verifyFetched(t.Context(), fx.refs[1], fx.entries[0])
			require.ErrorIs(t, err, tc.want)
			require.Equal(t, tc.bindings, e.bindings)
			require.Equal(t, tc.importRetries, e.importRetries)
		})
	}
}

func TestFetchedReplayAuthenticatesThePairConcurrently(t *testing.T) {
	fx := newPageFixture(t)
	exec := &combinedReplayExecutor{RecoveryExecutor: fx.executor(), status: shardnode.StatusValid}
	r := fx.recovery(nil, exec)
	trust := &replayTrustBarrier{TrustBases: r.Context.Observation.TrustBases, both: make(chan struct{})}
	r.Context.Observation.TrustBases = trust
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	_, _, err := r.verifyFetched(ctx, fx.refs[1], fx.entries[0])
	require.NoError(t, err, "neither independent trust lookup can finish before the other starts")
	require.EqualValues(t, 2, trust.calls.Load())

	r.Context.Observation.TrustBases = trust.TrustBases
	malformed := fx.entries[0]
	malformed.AuthorizingUC = &types.UnicityCertificate{}
	malformed.ResultingUC = &types.UnicityCertificate{}
	_, _, err = r.verifyFetched(t.Context(), fx.refs[1], malformed)
	require.ErrorIs(t, err, ErrRecoveryConflict)
	require.ErrorContains(t, err, "original authorization", "the authorizing failure wins if both checks fail")
	malformed.AuthorizingUC = fx.entries[0].AuthorizingUC
	_, _, err = r.verifyFetched(t.Context(), fx.refs[1], malformed)
	require.ErrorIs(t, err, ErrRecoveryConflict)
	require.ErrorContains(t, err, "resulting certificate")
	require.Equal(t, 1, exec.bindings, "no block with a rejected certificate reaches the binding check")
}

type replayTrustBarrier struct {
	observation.TrustBases
	calls atomic.Int32
	both  chan struct{}
}

func (b *replayTrustBarrier) GetByEpoch(ctx context.Context, epoch uint64) (*types.RootTrustBaseV1, error) {
	if b.calls.Add(1) == 2 {
		close(b.both)
	}
	select {
	case <-b.both:
		return b.TrustBases.GetByEpoch(ctx, epoch)
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}
