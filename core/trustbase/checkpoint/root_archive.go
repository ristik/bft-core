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

	"github.com/unicitynetwork/bft-go-base/types"
)

const (
	RootArchiveManifestName  = "root-boundary.json"
	RootArchiveManifestLimit = 256 << 10
	rootArchiveMaxFiles      = 1024
	rootArchiveMaxFileBytes  = 1 << 30
	rootArchiveMaxBytes      = 16 << 30
	// RootArchiveActivationPage bounds the activation bundles one page carries: a boundary at epoch N needs N-1 of them, so paging keeps the
	// file count within rootArchiveMaxFiles however deep the boundary is.
	RootArchiveActivationPage = 256
	// RootArchiveHistoryPage bounds the signed entries one page carries; the whole history is still verified end to end after it is loaded.
	RootArchiveHistoryPage = 4096
)

// The role of a file in an archive. An inventory too large for one object is carried in pages of a bounded count: a boundary deep enough
// (epoch 1024 needs 1023 activation bundles) would otherwise exceed the manifest's file bound before any record page.
const (
	RoleSidecar            = "sidecar"
	RoleActivation         = "activation"
	RoleActivationPage     = "activation-page"
	RoleHistory            = "history"
	RoleHistoryPage        = "history-page"
	RoleHistoricalEvidence = "historical-evidence"
	RoleRecordPage         = "record-page"
	RoleDutyInput          = "duty-input"
)

// ErrArchiveInventory marks a malformed inventory inside one archive copy: a page that is not a bounded array of items, two bundles for one
// epoch, an entry outside the boundary's epoch range, or a record prefix that is not a chain. It says nothing about the boundary this history
// names, so selection skips and reports the copy instead of stopping; another supplied copy may carry the same boundary intact.
var ErrArchiveInventory = errors.New("root boundary archive inventory is malformed")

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

// SplitArchivePages encodes items into successive pages of at most perPage, each page one CBOR array of the items in order. An operator
// exports an inventory that outgrows a single object this way, and the importer verifies every item of every page exactly as it verifies the
// items of a single file.
func SplitArchivePages(items [][]byte, perPage int) ([][]byte, error) {
	if perPage <= 0 {
		return nil, fmt.Errorf("%w: page size %d", ErrBounds, perPage)
	}
	pages := make([][]byte, 0, (len(items)+perPage-1)/perPage)
	for start := 0; start < len(items); start += perPage {
		page, err := types.Cbor.Marshal(items[start:min(start+perPage, len(items))])
		if err != nil {
			return nil, err
		}
		pages = append(pages, page)
	}
	return pages, nil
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
		case RoleSidecar, RoleActivation, RoleActivationPage, RoleHistory, RoleHistoryPage, RoleHistoricalEvidence, RoleRecordPage, RoleDutyInput:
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
	if counts[RoleSidecar] != 1 {
		return fmt.Errorf("root boundary archive requires exactly one %s file", RoleSidecar)
	}
	// One object or bounded pages, never both: two inventories of one epoch could disagree.
	for _, kind := range []struct{ single, page string }{{RoleActivation, RoleActivationPage}, {RoleHistory, RoleHistoryPage}} {
		switch {
		case counts[kind.single] == 1 && counts[kind.page] > 0,
			counts[kind.single] == 0 && counts[kind.page] == 0,
			counts[kind.single] > 1:
			return fmt.Errorf("root boundary archive requires one %s file or %s pages, not both", kind.single, kind.page)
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
