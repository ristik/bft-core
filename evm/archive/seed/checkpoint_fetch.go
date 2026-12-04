package seed

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/unicitynetwork/bft-go-base/types"
	"golang.org/x/sys/unix"
)

const (
	checkpointIndexName   = "index.json"
	checkpointIndexFormat = "unicity.seed.index.v1"
	maxCheckpointVersions = 8
	maxCheckpointIndex    = 4096
)

type checkpointIndex struct {
	Format      string   `json:"format"`
	Checkpoints []string `json:"checkpoints"` // manifest digests, used as directory names
}

func decodeCheckpointIndex(raw []byte) (checkpointIndex, error) {
	var index checkpointIndex
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&index); err != nil {
		return index, refuse("decoding the checkpoint index: %v", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return index, refuse("the checkpoint index has trailing data")
	}
	if index.Format != checkpointIndexFormat || len(index.Checkpoints) == 0 || len(index.Checkpoints) > maxCheckpointVersions {
		return index, refuse("invalid checkpoint index format or generation count")
	}
	seen := make(map[string]bool, len(index.Checkpoints))
	for _, digest := range index.Checkpoints {
		value, ok := strings.CutPrefix(digest, "0x")
		b, err := hex.DecodeString(value)
		if !ok || err != nil || len(b) != 32 || value != strings.ToLower(value) || seen[digest] {
			return index, refuse("invalid or duplicate checkpoint manifest digest %q", digest)
		}
		seen[digest] = true
	}
	return index, nil
}

// CheckpointOptions contains the local trust inputs and download budget.
type CheckpointOptions struct {
	Pins     Pins
	Genesis  *types.RootTrustBaseV1
	MaxBytes int64 // zero uses the format's limit
	Progress func(received, total int64)
}

func (o CheckpointOptions) byteLimit() int64 {
	if o.MaxBytes == 0 {
		return maxCheckpointBytes
	}
	return o.MaxBytes
}

// VerifiedCheckpoint is a certified pin and its verified seed evidence. The execution
// importer independently authenticates the opaque state using the certified block hash.
type VerifiedCheckpoint struct {
	*Verified
	Pin *RestorePin
}

// ReadCheckpointPin verifies the metadata needed to restore and gets the certified block
// hash and BodyID. The caller still has to run the execution importer on state/.
func ReadCheckpointPin(dir string, opt CheckpointOptions) (*VerifiedCheckpoint, error) {
	d, err := openSeedDir(dir)
	if err != nil {
		return nil, err
	}
	defer d.Close()
	return readCheckpointPin(d, opt)
}

func readCheckpointPin(d *seedDir, opt CheckpointOptions) (*VerifiedCheckpoint, error) {
	raw, err := d.read(ManifestName, MaxManifestBytes)
	if err != nil {
		return nil, err
	}
	return readCheckpointEvidence(raw, opt, func(f File) ([]byte, error) { return d.read(f.Name, f.Size) })
}

func readCheckpointEvidence(raw []byte, opt CheckpointOptions, read func(File) ([]byte, error)) (*VerifiedCheckpoint, error) {
	m, err := decodeCheckpointManifest(raw, opt.byteLimit())
	if err != nil {
		return nil, err
	}
	files := make(map[string][]byte, m.evidenceCount())
	for _, f := range m.Files[:m.evidenceCount()] {
		b, err := read(f)
		if err != nil {
			return nil, fmt.Errorf("reading %s: %w", f.Name, err)
		}
		files[f.Name] = b
	}
	v, pin, err := verifyCheckpointEvidence(raw, m, files, opt.Pins, opt.Genesis)
	if err != nil {
		return nil, err
	}
	return &VerifiedCheckpoint{Verified: v, Pin: pin}, nil
}

// FetchCheckpoint selects the newest certified checkpoint listed at source and downloads
// its files. Once selected, retries use that same manifest, even if the index has moved.
// The output directory appears only after every file has been checked.
func FetchCheckpoint(ctx context.Context, source, out string, opt CheckpointOptions) (*VerifiedCheckpoint, error) {
	if _, err := normalize(source); err != nil {
		return nil, err
	}
	source = strings.TrimRight(strings.TrimSpace(source), "/")
	out = filepath.Clean(out)
	unlock, err := lockCheckpoint(out + ".download.lock")
	if err != nil {
		return nil, err
	}
	defer unlock()
	if current, err := openSeedDir(out); !errors.Is(err, os.ErrNotExist) {
		if err != nil {
			return nil, err
		}
		defer current.Close()
		v, err := readCheckpointPin(current, opt)
		if err != nil {
			return nil, err
		}
		return v, walkCheckpointState(current, v.Manifest, opt.Progress, nil)
	}

	c := defaultClient()
	stage := out + ".download"
	staged, err := openSeedDir(stage)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	var v *VerifiedCheckpoint
	if staged != nil {
		// A stage can exist before its manifest is committed. Never change selection after it is.
		raw, readErr := staged.read(ManifestName, MaxManifestBytes)
		if readErr == nil {
			v, readErr = readCheckpointEvidence(raw, opt, func(f File) ([]byte, error) {
				return staged.read(f.Name, f.Size)
			})
			if readErr != nil {
				staged.Close()
				return nil, readErr
			}
		}
		staged.Close()
		if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
			return nil, readErr
		}
	}
	if v == nil {
		v, err = newestCheckpoint(ctx, c, source, opt)
		if err != nil {
			return nil, err
		}
		if err := mkdirCheckpoint(stage, 0o700); err != nil {
			return nil, err
		}
		for _, f := range v.Manifest.Files[:v.Manifest.evidenceCount()] {
			b := v.Files[f.Name]
			if err := writeCheckpointFile(filepath.Join(stage, f.Name), func(w io.Writer) error {
				_, err := w.Write(b)
				return err
			}); err != nil {
				return nil, err
			}
		}
		if err := writeCheckpointFile(filepath.Join(stage, ManifestName), func(w io.Writer) error {
			_, err := w.Write(v.ManifestRaw)
			return err
		}); err != nil {
			return nil, err
		}
		if err := syncDirectory(stage); err != nil {
			return nil, err
		}
	}
	if err := mkdirCheckpoint(filepath.Join(stage, CheckpointState), 0o700); err != nil {
		return nil, err
	}
	staged, err = openSeedDir(stage)
	if err != nil {
		return nil, err
	}
	defer staged.Close()
	base := source + "/" + v.ManifestDigest
	if err := walkCheckpointState(staged, v.Manifest, opt.Progress, func(f File) error {
		return fetchCheckpointFile(ctx, c, base, filepath.Join(stage, f.Name), f)
	}); err != nil {
		return nil, err
	}
	if err := syncDirectory(filepath.Join(stage, CheckpointState)); err != nil {
		return nil, err
	}
	if err := publishLocked(stage, out, false); err != nil {
		return nil, err
	}
	return v, syncDirectory(filepath.Dir(out))
}

func newestCheckpoint(ctx context.Context, c *http.Client, source string, opt CheckpointOptions) (*VerifiedCheckpoint, error) {
	raw, err := get(ctx, c, source, checkpointIndexName, maxCheckpointIndex)
	if err != nil {
		return nil, err
	}
	index, err := decodeCheckpointIndex(raw)
	if err != nil {
		return nil, err
	}
	var best *VerifiedCheckpoint
	var rejected []error
	for _, digest := range index.Checkpoints {
		base := source + "/" + digest
		v, err := checkpointFromSource(ctx, c, base, digest, opt)
		if err != nil {
			rejected = append(rejected, fmt.Errorf("checkpoint %s: %w", digest, err))
			continue
		}
		if best == nil || v.Manifest.ExecutionCheckpoint.Height > best.Manifest.ExecutionCheckpoint.Height {
			best = v
		}
	}
	if best == nil {
		return nil, refuse("no checkpoint in the index verified: %w", errors.Join(rejected...))
	}
	return best, nil
}

func checkpointFromSource(ctx context.Context, c *http.Client, base, digest string, opt CheckpointOptions) (*VerifiedCheckpoint, error) {
	raw, err := get(ctx, c, base, ManifestName, MaxManifestBytes)
	if err != nil {
		return nil, err
	}
	if ManifestDigest(raw) != digest {
		return nil, refuse("manifest digest differs from its index entry")
	}
	return readCheckpointEvidence(raw, opt, func(f File) ([]byte, error) {
		return get(ctx, c, base, f.Name, f.Size)
	})
}

func walkCheckpointState(dir *seedDir, m *Manifest, progress func(int64, int64), repair func(File) error) error {
	state, err := dir.openState()
	if err != nil {
		return err
	}
	defer state.Close()
	files := m.Files[m.evidenceCount():]
	var total, received int64
	for _, f := range files {
		total += f.Size
	}
	if progress != nil {
		progress(received, total)
	}
	for _, f := range files {
		name, _ := checkpointStateFile(f.Name)
		r, _, err := state.openRegular(name, f.Size)
		if err == nil {
			err = copyCheckpointFile(io.Discard, r, f)
			r.Close()
		}
		if err != nil && repair != nil {
			err = repair(f)
		}
		if err != nil {
			return fmt.Errorf("checkpoint file %s: %w", f.Name, err)
		}
		received += f.Size
		if progress != nil {
			progress(received, total)
		}
	}
	return nil
}

func fetchCheckpointFile(ctx context.Context, c *http.Client, base, out string, f File) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/"+f.Name, nil)
	if err != nil {
		return err
	}
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: %s", req.URL, resp.Status)
	}
	if resp.ContentLength >= 0 && resp.ContentLength != f.Size {
		return refuse("%s: HTTP size %d differs from manifest size %d", f.Name, resp.ContentLength, f.Size)
	}
	return writeCheckpointFile(out, func(w io.Writer) error {
		return copyCheckpointFile(w, resp.Body, f)
	})
}

func lockCheckpoint(path string) (func(), error) {
	fd, err := unix.Open(path, unix.O_CREAT|unix.O_RDWR|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0o600)
	if err != nil {
		return nil, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG {
		unix.Close(fd)
		return nil, refuse("lock %s is not a regular file", path)
	}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("locking %s: %w", path, err)
	}
	return func() { _ = unix.Close(fd) }, nil
}

func mkdirCheckpoint(path string, mode os.FileMode) error {
	if err := os.Mkdir(path, mode); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	d, err := openSeedDir(path)
	if err != nil {
		return err
	}
	d.Close()
	return nil
}

func writeCheckpointFile(path string, write func(io.Writer) error) error {
	partial := filepath.Join(filepath.Dir(path), ".partial-"+filepath.Base(path))
	if err := os.Remove(partial); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	f, err := os.OpenFile(partial, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(partial) }()
	if err := write(f); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(partial, path)
}

func syncDirectory(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}
