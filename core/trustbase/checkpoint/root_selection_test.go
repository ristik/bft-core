package checkpoint_test

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/core/trustbase/checkpoint"
)

func TestSelectRootArchive(t *testing.T) {
	f := newFixture(t)
	d := deploymentOf(t, f)
	olderID := entryID(t, f.entry)
	newer := sign(t, build(t, f.entry, facts(f.members, f.entry.Epoch+1, 2000, rep(23))), f.members[:3]...)
	newerID := entryID(t, newer)
	h := historyOf(t, d, f.genesis, f.entry, newer)
	raw, err := checkpoint.Export(f.evidence, checkpoint.Limits{})
	require.NoError(t, err)
	archive := func(id [32]byte, net uint64) string {
		t.Helper()
		dir := t.TempDir()
		root, err := os.OpenRoot(dir)
		require.NoError(t, err)
		defer root.Close()
		files := []checkpoint.RootArchiveObject{{Role: "sidecar", Path: "sidecar"}, {Role: "history", Path: "history"}, {Role: "activation", Path: "activation"}}
		for _, file := range files {
			require.NoError(t, root.WriteFile(file.Path, raw, 0o600))
		}
		key := checkpoint.RootArchiveKey{Network: net, GenesisEntryID: hex.EncodeToString(d.Pins.GenesisEntryID[:]),
			ProtocolConfigID: hex.EncodeToString(d.Pins.ConfigID[:]), SuccessorEntryID: hex.EncodeToString(id[:])}
		m, err := checkpoint.BuildRootArchiveManifest(root, key, files)
		require.NoError(t, err)
		data, err := json.Marshal(m)
		require.NoError(t, err)
		require.NoError(t, root.WriteFile(checkpoint.RootArchiveManifestName, data, 0o600))
		return dir
	}
	olderDir, newerDir := archive(olderID, network), archive(newerID, network)
	calls := 0
	prepare := func(_ context.Context, _ *os.Root, _ checkpoint.RootArchiveManifest, opened checkpoint.Audited, watermark uint64) error {
		calls++
		require.Equal(t, olderID, opened.EntryID)
		require.Equal(t, newer.Epoch, watermark)
		return nil
	}

	// The newer archive is tried first even though it is listed second. Its
	// intact file proves the older successor, so fallback must stop.
	_, err = checkpoint.SelectRootArchive(t.Context(), d, h, network, olderID, newerID, []string{olderDir, newerDir}, prepare)
	require.ErrorIs(t, err, checkpoint.ErrPinned)
	require.Zero(t, calls)

	// Withholding that file instead allows the older snapshot to be tried,
	// while still requiring its suffix to prove the newer installed position.
	require.NoError(t, os.Remove(filepath.Join(newerDir, "sidecar")))
	selected, err := checkpoint.SelectRootArchive(t.Context(), d, h, network, olderID, newerID, []string{olderDir, newerDir}, prepare)
	require.NoError(t, err)
	require.Equal(t, olderDir, selected.Directory)
	require.Equal(t, newerID, selected.WatermarkID)
	require.Len(t, selected.Skipped, 1)
	require.Equal(t, 1, calls)

	foreignDir := archive(olderID, network+1)
	_, err = checkpoint.SelectRootArchive(t.Context(), d, h, network, olderID, newerID, []string{olderDir, foreignDir}, prepare)
	require.ErrorIs(t, err, checkpoint.ErrPinned)
	_, err = checkpoint.SelectRootArchive(t.Context(), d, h, network, rep32(42), newerID, []string{olderDir}, prepare)
	require.ErrorIs(t, err, checkpoint.ErrPinned)
	require.Equal(t, 1, calls)
}

// A copy that is malformed or damaged in transport must not abort selection: it is skipped and reported, so an intact copy still installs.
// Only what the trusted pins or authenticated evidence contradict is fatal.
func TestSelectRootArchiveSkipsBrokenCopies(t *testing.T) {
	f := newFixture(t)
	d := deploymentOf(t, f)
	id := entryID(t, f.entry)
	h := historyOf(t, d, f.genesis, f.entry)
	raw, err := checkpoint.Export(f.evidence, checkpoint.Limits{})
	require.NoError(t, err)
	key := checkpoint.RootArchiveKey{Network: network, GenesisEntryID: hex.EncodeToString(d.Pins.GenesisEntryID[:]),
		ProtocolConfigID: hex.EncodeToString(d.Pins.ConfigID[:]), SuccessorEntryID: hex.EncodeToString(id[:])}
	// write lays out one copy: an intact sidecar, or a damaged one that no longer matches the manifest's digest.
	write := func(damage bool, edit func([]byte) []byte) string {
		t.Helper()
		dir := t.TempDir()
		root, err := os.OpenRoot(dir)
		require.NoError(t, err)
		defer root.Close()
		sidecar := raw
		if damage {
			sidecar = append(append([]byte(nil), raw...), 0)
		}
		files := []checkpoint.RootArchiveObject{{Role: "sidecar", Path: "sidecar"}, {Role: "activation", Path: "activation"}, {Role: "history", Path: "history"}}
		require.NoError(t, root.WriteFile("sidecar", sidecar, 0o600))
		for _, name := range []string{"activation", "history"} {
			require.NoError(t, root.WriteFile(name, raw, 0o600))
		}
		m, err := checkpoint.BuildRootArchiveManifest(root, key, files)
		require.NoError(t, err)
		b, err := json.Marshal(m)
		require.NoError(t, err)
		if edit != nil {
			b = edit(b)
		}
		require.NoError(t, root.WriteFile(checkpoint.RootArchiveManifestName, b, 0o600))
		return dir
	}
	good := write(false, nil)
	brokenJSON := write(false, func([]byte) []byte { return []byte("{not json") })
	damaged := write(true, nil)

	calls := 0
	prepare := func(_ context.Context, _ *os.Root, _ checkpoint.RootArchiveManifest, opened checkpoint.Audited, _ uint64) error {
		calls++
		require.Equal(t, id, opened.EntryID)
		return nil
	}
	selected, err := checkpoint.SelectRootArchive(t.Context(), d, h, network, id, id, []string{brokenJSON, damaged, good}, prepare)
	require.NoError(t, err)
	require.Equal(t, good, selected.Directory)
	require.Len(t, selected.Skipped, 2)
	require.Equal(t, 1, calls)

	// Nothing selectable left: the report names every copy, and the failure is unavailable rather than a contradiction.
	_, err = checkpoint.SelectRootArchive(t.Context(), d, h, network, id, id, []string{brokenJSON, damaged}, prepare)
	require.ErrorIs(t, err, checkpoint.ErrRootArchiveUnavailable)
	require.Equal(t, 1, calls)
}
