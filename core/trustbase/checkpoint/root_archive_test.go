package checkpoint

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-go-base/types"
)

func TestRootArchiveManifest(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, root.Close()) })
	key := RootArchiveKey{Network: 5, GenesisEntryID: strings.Repeat("01", 32), ProtocolConfigID: strings.Repeat("02", 32), SuccessorEntryID: strings.Repeat("03", 32)}
	files := []RootArchiveObject{{Role: "sidecar", Path: "sidecar"}, {Role: "activation", Path: "activation"}, {Role: "history", Path: "history"}}
	for _, f := range files {
		require.NoError(t, os.WriteFile(filepath.Join(dir, f.Path), []byte(f.Path), 0o600))
	}
	manifest, err := BuildRootArchiveManifest(root, key, files)
	require.NoError(t, err)
	raw, err := json.Marshal(manifest)
	require.NoError(t, err)
	decoded, err := DecodeRootArchiveManifest(raw)
	require.NoError(t, err)
	require.Equal(t, manifest, decoded)
	digest := Digest([]byte("sidecar"))
	require.Equal(t, int64(7), decoded.Files[0].Size)
	require.Equal(t, hex.EncodeToString(digest[:]), decoded.Files[0].SHA256)
	_, err = DecodeRootArchiveManifest(append(raw, []byte("{}")...))
	require.ErrorContains(t, err, "trailing")
	_, err = DecodeRootArchiveManifest(make([]byte, RootArchiveManifestLimit+1))
	require.ErrorIs(t, err, ErrBounds)

	_, err = BuildRootArchiveManifest(root, key, files[:2])
	require.ErrorContains(t, err, "one history")
	_, err = BuildRootArchiveManifest(root, key, append(files, RootArchiveObject{Role: "record-page", Path: "history"}))
	require.ErrorContains(t, err, "duplicate")
	_, err = BuildRootArchiveManifest(root, key, append(files, RootArchiveObject{Role: "record-page", Path: "../outside"}))
	require.ErrorContains(t, err, "invalid")
	outside := filepath.Join(t.TempDir(), "outside")
	require.NoError(t, os.WriteFile(outside, []byte("outside"), 0o600))
	require.NoError(t, os.Symlink(outside, filepath.Join(dir, "link")))
	_, err = BuildRootArchiveManifest(root, key, append(files, RootArchiveObject{Role: "record-page", Path: "link"}))
	require.Error(t, err)
}

// An inventory too large for one object, or for one file per epoch, is carried in bounded pages: the manifest accepts that form, and refuses
// an archive that offers both forms at once, where two inventories of one epoch could disagree.
func TestRootArchiveManifestPagesDeepInventories(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, root.Close()) })
	key := RootArchiveKey{Network: 5, GenesisEntryID: strings.Repeat("01", 32), ProtocolConfigID: strings.Repeat("02", 32), SuccessorEntryID: strings.Repeat("03", 32)}
	write := func(name string) {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(name), 0o600))
	}
	paged := []RootArchiveObject{{Role: RoleSidecar, Path: "sidecar"}, {Role: RoleHistoryPage, Path: "history-000"}, {Role: RoleHistoryPage, Path: "history-001"},
		{Role: RoleActivationPage, Path: "activation-000"}}
	for _, f := range paged {
		write(f.Path)
	}
	manifest, err := BuildRootArchiveManifest(root, key, paged)
	require.NoError(t, err)
	require.Len(t, manifest.Files, len(paged))

	both := []RootArchiveObject{{Role: RoleSidecar, Path: "sidecar"}, {Role: RoleHistory, Path: "history"}, {Role: RoleHistoryPage, Path: "history-000"},
		{Role: RoleActivation, Path: "activation"}}
	for _, f := range both {
		write(f.Path)
	}
	_, err = BuildRootArchiveManifest(root, key, both)
	require.ErrorContains(t, err, "not both")
	_, err = BuildRootArchiveManifest(root, key, []RootArchiveObject{{Role: RoleSidecar, Path: "sidecar"}, {Role: RoleHistory, Path: "history"},
		{Role: RoleActivation, Path: "activation"}, {Role: RoleActivationPage, Path: "activation-000"}})
	require.ErrorContains(t, err, "not both")
}

// SplitArchivePages keeps the items in order and every page within the bound, including the last partial one.
func TestSplitArchivePages(t *testing.T) {
	items := make([][]byte, 257)
	for i := range items {
		items[i] = []byte{byte(i), byte(i >> 8)}
	}
	pages, err := SplitArchivePages(items, 256)
	require.NoError(t, err)
	require.Len(t, pages, 2)
	var got [][]byte
	for _, page := range pages {
		var decoded [][]byte
		require.NoError(t, types.Cbor.Unmarshal(page, &decoded))
		require.LessOrEqual(t, len(decoded), 256)
		got = append(got, decoded...)
	}
	require.Equal(t, items, got)
	empty, err := SplitArchivePages(nil, 256)
	require.NoError(t, err)
	require.Empty(t, empty)
	_, err = SplitArchivePages(items, 0)
	require.ErrorIs(t, err, ErrBounds)
}
