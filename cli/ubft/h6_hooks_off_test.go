//go:build !h6hooks

package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDefaultBuildHasNoH6CommitGate(t *testing.T) {
	binary := filepath.Join(t.TempDir(), "ubft")
	out, err := exec.CommandContext(t.Context(), "go", "build", "-o", binary, ".").CombinedOutput()
	require.NoError(t, err, string(out))

	out, err = exec.CommandContext(t.Context(), "go", "tool", "nm", binary).CombinedOutput()
	require.NoError(t, err, string(out))
	require.Contains(t, string(out), ".(*ConsensusManager).admitOwnHandoff", "the normal trial is linked")
	require.NotContains(t, string(out), ".h6CommitGate")
	require.NotContains(t, string(out), ".errH6CommitRefused")
	data, err := os.ReadFile(binary)
	require.NoError(t, err)
	require.False(t, bytes.Contains(data, []byte("UBFT_H6_COMMIT_GATE")), "the production binary contains the H6 gate input")

	out, err = exec.CommandContext(t.Context(), binary, "root-node", "run", "--h6-commit-gate=/tmp/gate").CombinedOutput()
	require.Error(t, err)
	require.Contains(t, string(out), "unknown flag: --h6-commit-gate")
}
