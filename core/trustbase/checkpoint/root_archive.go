package checkpoint

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
)

const (
	RootArchiveManifestName  = "root-boundary.json"
	RootArchiveManifestLimit = 256 << 10
	rootArchiveMaxFiles      = 1024
	rootArchiveMaxFileBytes  = 1 << 30
	rootArchiveMaxBytes      = 16 << 30
)

// RootArchiveKey locates an archive. Only independently supplied pins and
// authenticated checkpoint evidence establish the identity of a boundary.
type RootArchiveKey struct {
	Network          uint64 `json:"network"`
	GenesisEntryID   string `json:"genesisEntryId"`
	ProtocolConfigID string `json:"protocolConfigId"`
	SuccessorEntryID string `json:"successorEntryId"`
}

// RootArchiveObject locates one artifact relative to the manifest directory.
// Activation contains the activation proof and full root snapshot.
type RootArchiveObject struct {
	Role   string `json:"role"`
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// RootArchiveManifest inventories the sidecar, activation bundle and signed
// history, with optional historical evidence, record pages and duty inputs.
// Its hashes detect transport damage. The importer must verify the contents.
type RootArchiveManifest struct {
	Version int                 `json:"version"`
	Key     RootArchiveKey      `json:"key"`
	Files   []RootArchiveObject `json:"files"`
}

// DecodeRootArchiveManifest bounds the input and refuses unknown fields and
// trailing JSON. It does not interpret any artifact the manifest names.
func DecodeRootArchiveManifest(raw []byte) (RootArchiveManifest, error) {
	var m RootArchiveManifest
	if len(raw) > RootArchiveManifestLimit {
		return m, fmt.Errorf("%w: root boundary manifest", ErrBounds)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return m, fmt.Errorf("root boundary manifest: %w", err)
	}
	if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) {
		return m, errors.New("root boundary manifest has trailing data")
	}
	return m, m.validate(true)
}

// BuildRootArchiveManifest hashes supplied files within a confined directory.
// The caller publishes the returned manifest only after every file is read.
func BuildRootArchiveManifest(root *os.Root, key RootArchiveKey, specs []RootArchiveObject) (RootArchiveManifest, error) {
	m := RootArchiveManifest{Version: 1, Key: key, Files: append([]RootArchiveObject(nil), specs...)}
	if err := m.validate(false); err != nil {
		return m, err
	}
	left := int64(rootArchiveMaxBytes)
	for i := range m.Files {
		f := &m.Files[i]
		size, digest, err := hashRootArchiveFile(root, f.Path, min(left, rootArchiveMaxFileBytes))
		if err != nil {
			return m, err
		}
		f.Size, f.SHA256 = size, digest
		left -= size
	}
	return m, m.validate(true)
}

func (m RootArchiveManifest) validate(hashes bool) error {
	if m.Version != 1 || m.Key.Network == 0 || !archiveID(m.Key.GenesisEntryID) || !archiveID(m.Key.ProtocolConfigID) || !archiveID(m.Key.SuccessorEntryID) {
		return errors.New("invalid root boundary archive version or key")
	}
	if len(m.Files) > rootArchiveMaxFiles {
		return fmt.Errorf("%w: too many root boundary files", ErrBounds)
	}
	counts := make(map[string]int)
	paths := make(map[string]bool)
	left := int64(rootArchiveMaxBytes)
	for _, f := range m.Files {
		switch f.Role {
		case "sidecar", "activation", "history", "historical-evidence", "record-page", "duty-input":
		default:
			return fmt.Errorf("unknown root boundary file role %q", f.Role)
		}
		counts[f.Role]++
		if f.Path == "." || f.Path == RootArchiveManifestName || !fs.ValidPath(f.Path) || strings.ContainsAny(f.Path, "\\:\x00") || len(f.Path) > 160 || paths[f.Path] {
			return fmt.Errorf("invalid or duplicate root boundary file path %q", f.Path)
		}
		paths[f.Path] = true
		if !hashes {
			continue
		}
		if f.Size <= 0 || f.Size > min(left, rootArchiveMaxFileBytes) || !archiveID(f.SHA256) {
			return fmt.Errorf("invalid size or digest of root boundary file %q", f.Path)
		}
		left -= f.Size
	}
	for _, role := range []string{"sidecar", "activation", "history"} {
		if counts[role] != 1 {
			return fmt.Errorf("root boundary archive requires exactly one %s file", role)
		}
	}
	return nil
}

func archiveID(s string) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == sha256.Size && strings.ToLower(s) == s && !bytes.Equal(b, make([]byte, sha256.Size))
}

func hashRootArchiveFile(root *os.Root, name string, max int64) (int64, string, error) {
	info, err := root.Stat(name)
	if err != nil {
		return 0, "", err
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > max {
		return 0, "", fmt.Errorf("%w: invalid root boundary file %q", ErrBounds, name)
	}
	f, err := root.Open(name)
	if err != nil {
		return 0, "", err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, max+1))
	if err != nil {
		return 0, "", err
	}
	if n != info.Size() {
		return 0, "", fmt.Errorf("root boundary file %q changed while hashing", name)
	}
	return n, hex.EncodeToString(h.Sum(nil)), nil
}
