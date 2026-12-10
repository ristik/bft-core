package checkpoint

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
)

// ErrRootArchiveUnavailable allows a retry with another archive on the same
// verified history. Authentication failures must never wrap it.
var ErrRootArchiveUnavailable = errors.New("root boundary archive unavailable")

// RootArchiveSelection keeps the verified boundary and the history watermark
// separate. A usable snapshot can predate a trusted position when the
// importer verifies a continuous suffix through that position.
type RootArchiveSelection struct {
	Directory      string
	Boundary       Audited
	WatermarkEpoch uint64
	WatermarkID    [32]byte
	Skipped        []string
}

// SelectRootArchive tries offline archives in descending successor epoch.
// The ancestry and the trust watermark come from the deployment and its
// authenticated history. prepare must verify the remaining archive and the
// suffix before accepting it, including coverage through watermarkEpoch.
// It may retry only for availability or local resource limits.
func SelectRootArchive(ctx context.Context, d Deployment, h *History, network uint64, confirmed, installed [32]byte, dirs []string,
	prepare func(context.Context, *os.Root, RootArchiveManifest, Audited, uint64) error,
) (RootArchiveSelection, error) {
	var selection RootArchiveSelection
	if len(dirs) == 0 || len(dirs) > rootArchiveMaxFiles || prepare == nil {
		return selection, errors.New("root boundary selection requires a bounded list of archives and an importer")
	}
	if d.Genesis == nil || uint64(d.Genesis.NetworkID) != network || network == 0 || h == nil || h.Pins() != d.Pins {
		return selection, ErrPinned
	}
	if _, err := ProfileOf(d.Genesis, d.GenesisEntry, d.Pins); err != nil {
		return selection, err
	}
	epochs := make(map[string]uint64, h.Tip())
	for epoch := uint64(1); epoch <= h.Tip(); epoch++ {
		id, err := h.entries[epoch].EntryID()
		if err != nil {
			return selection, err
		}
		epochs[hex.EncodeToString(id[:])] = epoch
	}
	selection.WatermarkEpoch = epochs[hex.EncodeToString(confirmed[:])]
	selection.WatermarkID = confirmed
	if selection.WatermarkEpoch < 2 {
		return selection, fmt.Errorf("%w: confirmed boundary is absent from the signed history", ErrPinned)
	}
	if installed != ([32]byte{}) {
		installedEpoch := epochs[hex.EncodeToString(installed[:])]
		if installedEpoch < 2 {
			return selection, fmt.Errorf("%w: installed boundary is absent from the signed history", ErrPinned)
		}
		if installedEpoch > selection.WatermarkEpoch {
			selection.WatermarkEpoch, selection.WatermarkID = installedEpoch, installed
		}
	}
	genesis := hex.EncodeToString(d.Pins.GenesisEntryID[:])
	config := hex.EncodeToString(d.Pins.ConfigID[:])
	type candidate struct {
		dir      string
		epoch    uint64
		manifest RootArchiveManifest
	}
	candidates := make([]candidate, 0, len(dirs))
	for _, dir := range dirs {
		if err := ctx.Err(); err != nil {
			return selection, err
		}
		m, err := readRootArchiveManifest(dir)
		if err != nil && skippableRootArchiveError(err) {
			selection.Skipped = append(selection.Skipped, fmt.Sprintf("%s: %v", dir, err))
			continue
		}
		if err != nil {
			return selection, fmt.Errorf("%s: %w", dir, err)
		}
		epoch := epochs[m.Key.SuccessorEntryID]
		if m.Key.Network != network || m.Key.GenesisEntryID != genesis || m.Key.ProtocolConfigID != config || epoch < 2 {
			return selection, fmt.Errorf("%s: %w", dir, ErrPinned)
		}
		candidates = append(candidates, candidate{dir, epoch, m})
	}
	sort.SliceStable(candidates, func(i, j int) bool { return candidates[i].epoch > candidates[j].epoch })
	for _, c := range candidates {
		if err := ctx.Err(); err != nil {
			return selection, err
		}
		boundary, err := openRootArchive(ctx, c.dir, c.manifest, d, h, selection.WatermarkEpoch, prepare)
		if err != nil && skippableRootArchiveError(err) {
			selection.Skipped = append(selection.Skipped, fmt.Sprintf("%s: %v", c.dir, err))
			continue
		}
		if err != nil {
			return selection, fmt.Errorf("%s: %w", c.dir, err)
		}
		selection.Directory, selection.Boundary = c.dir, boundary
		return selection, nil
	}
	return selection, fmt.Errorf("%w: %v", ErrRootArchiveUnavailable, selection.Skipped)
}

// skippableRootArchiveError separates a copy that cannot serve this boundary from one that stops the selection. A copy whose manifest or
// sidecar does not decode, whose bytes fail their transport digest, or whose evidence does not authenticate is not the boundary this
// history names: another supplied copy may be, so it is skipped and reported. A pin inconsistency or a disagreement between authenticated
// sources is no matter of which copy is asked, and it stops the selection. A cancelled context is not a copy's fault either.
func skippableRootArchiveError(err error) bool {
	switch {
	case err == nil:
		return false
	case errors.Is(err, ErrPinned), errors.Is(err, ErrConflict),
		errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return false
	}
	return true
}

func readRootArchiveManifest(dir string) (RootArchiveManifest, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return RootArchiveManifest{}, err
	}
	defer root.Close()
	raw, err := readRootArchiveBytes(root, RootArchiveManifestName, RootArchiveManifestLimit)
	if err != nil {
		return RootArchiveManifest{}, err
	}
	return DecodeRootArchiveManifest(raw)
}

func openRootArchive(ctx context.Context, dir string, m RootArchiveManifest, d Deployment, h *History, watermark uint64,
	prepare func(context.Context, *os.Root, RootArchiveManifest, Audited, uint64) error,
) (Audited, error) {
	root, err := os.OpenRoot(dir)
	if errors.Is(err, os.ErrNotExist) {
		return Audited{}, fmt.Errorf("%w: %w", ErrRootArchiveUnavailable, err)
	}
	if err != nil {
		return Audited{}, err
	}
	defer root.Close()
	for _, file := range m.Files {
		if file.Role != "sidecar" {
			continue
		}
		raw, err := ReadRootArchiveObject(root, file, int64(DefaultLimits().MaxTotal))
		if err != nil {
			return Audited{}, err
		}
		boundary, err := OpenEvidence(d, h, raw, Limits{})
		if err != nil {
			return Audited{}, err
		}
		if hex.EncodeToString(boundary.EntryID[:]) != m.Key.SuccessorEntryID {
			return Audited{}, fmt.Errorf("%w: sidecar names another successor", ErrPinned)
		}
		if err := prepare(ctx, root, m, boundary, watermark); err != nil {
			return Audited{}, err
		}
		return boundary, nil
	}
	return Audited{}, errors.New("root boundary archive has no sidecar")
}

// ReadRootArchiveObject checks the bytes read against their transport digest.
// A missing, damaged or oversized copy can be retried from another source.
func ReadRootArchiveObject(root *os.Root, file RootArchiveObject, limit int64) ([]byte, error) {
	if file.Size <= 0 || file.Size > min(limit, rootArchiveMaxFileBytes) {
		return nil, fmt.Errorf("%w: invalid size of %q", ErrBounds, file.Path)
	}
	raw, err := readRootArchiveBytes(root, file.Path, file.Size)
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("%w: %w", ErrRootArchiveUnavailable, err)
	}
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(raw)
	if int64(len(raw)) != file.Size || hex.EncodeToString(digest[:]) != file.SHA256 {
		return nil, fmt.Errorf("%w: transport digest or size mismatch for %q", ErrRootArchiveUnavailable, file.Path)
	}
	return raw, nil
}

func readRootArchiveBytes(root *os.Root, name string, limit int64) ([]byte, error) {
	info, err := root.Stat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return nil, fmt.Errorf("%w: invalid size or type of %q", ErrBounds, name)
	}
	f, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > limit {
		return nil, fmt.Errorf("%w: %q grew past its limit", ErrBounds, name)
	}
	return raw, nil
}
