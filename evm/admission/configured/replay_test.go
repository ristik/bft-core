package configuredadmission

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/shardnode"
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
