package cmd

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-go-base/types"
)

// A lineage past epoch 1,024 is an ordinary history, not a refusal: the reader takes more entries than the old cap and accepts a page of them,
// which is the form a deep boundary's archive carries.
func TestReadHistoryReadsPagesAndADeepLineage(t *testing.T) {
	c := newCheckpointImportFixture(t)
	entry, err := os.ReadFile(c.genesisFile)
	require.NoError(t, err)

	const deep = 1025
	dir := t.TempDir()
	for i := range deep {
		require.NoError(t, os.WriteFile(filepath.Join(dir, fmt.Sprintf("e%04d.cbor", i)), entry, 0o600))
	}
	got, err := readHistory(dir)
	require.NoError(t, err, "a history of %d entry files must be readable", deep)
	require.Len(t, got, deep)

	entries := make([][]byte, deep)
	for i := range entries {
		entries[i] = entry
	}
	page, err := types.Cbor.Marshal(entries)
	require.NoError(t, err)
	pageFile := filepath.Join(t.TempDir(), "history-000.cbor")
	require.NoError(t, os.WriteFile(pageFile, page, 0o600))
	paged, err := readHistory(pageFile)
	require.NoError(t, err)
	require.Len(t, paged, deep)

	// A page and single files in one list are the same history.
	mixed, err := readHistory(pageFile + "," + c.genesisFile)
	require.NoError(t, err)
	require.Len(t, mixed, deep+1)

	// A file that decodes as neither is refused by name, not silently skipped.
	bad := filepath.Join(t.TempDir(), "history-bad.cbor")
	require.NoError(t, os.WriteFile(bad, []byte("not an entry"), 0o600))
	_, err = readHistory(bad)
	require.ErrorContains(t, err, "history-bad.cbor")
}
