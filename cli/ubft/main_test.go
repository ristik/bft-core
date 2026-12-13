package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCommandExitCodeAfterQuitSignal(t *testing.T) {
	sigCtx, cancel := context.WithCancelCause(t.Context())
	cause := fmt.Errorf("terminated: %w", errQuitSignal)
	cancel(cause)
	flushErr := errors.New("flushing root chain: directory sync failed")
	tests := []struct {
		name       string
		err        error
		wantCode   int
		diagnostic string
	}{
		{name: "clean exit"},
		{name: "cancelled", err: context.Canceled},
		{name: "wrapped joined cancellation", err: fmt.Errorf("stopping: %w", errors.Join(context.Canceled, cause))},
		{name: "cancelled and flush failed", err: errors.Join(context.Canceled, errors.Join(flushErr)), wantCode: 1, diagnostic: flushErr.Error()},
		{name: "only flush failed", err: flushErr, wantCode: 1, diagnostic: flushErr.Error()},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var stderr bytes.Buffer
			require.Equal(t, test.wantCode, commandExitCode(sigCtx, test.err, &stderr))
			if test.diagnostic == "" {
				require.Empty(t, stderr.String())
			} else {
				require.Contains(t, stderr.String(), test.diagnostic)
			}
		})
	}
}

func TestCommandExitCodeForUnrelatedCancellation(t *testing.T) {
	var stderr bytes.Buffer
	require.Equal(t, 1, commandExitCode(t.Context(), context.Canceled, &stderr))
	require.Contains(t, stderr.String(), context.Canceled.Error())
}
