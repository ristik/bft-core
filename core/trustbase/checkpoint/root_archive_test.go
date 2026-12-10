package checkpoint

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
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
