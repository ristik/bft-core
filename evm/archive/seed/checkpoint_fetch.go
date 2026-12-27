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
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	q3format "github.com/unicitynetwork/bft-core/core/epoch/format"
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
		if !validCheckpointDigest(digest) || seen[digest] {
			return index, refuse("invalid or duplicate checkpoint manifest digest %q", digest)
		}
		seen[digest] = true
	}
	return index, nil
}

func validCheckpointDigest(digest string) bool {
	value, ok := strings.CutPrefix(digest, "0x")
	b, err := hex.DecodeString(value)
	return ok && err == nil && len(b) == 32 && value == strings.ToLower(value)
}

func checkCheckpointSpace(path string, needed int64) error {
	if needed <= 0 {
		return nil
	}
	var stat unix.Statfs_t
	if err := unix.Statfs(path, &stat); err != nil {
		return fmt.Errorf("checking checkpoint space in %s: %w", path, err)
	}
	if blocks := uint64((needed-1)/int64(stat.Bsize) + 1); uint64(stat.Bavail) < blocks {
		return refuse("%s needs %d bytes of free space for this checkpoint", path, needed)
	}
	return nil
}

// CheckpointOptions contains the local trust inputs and download budget.
type CheckpointOptions struct {
	Pins    Pins
	Genesis *types.RootTrustBaseV1
	// Protocol is the deployment's pinned protocol tuple. The zero value selects the default a root without a pin takes (HistoryProtocol);
	// a history of another tuple is refused.
	Protocol q3format.ProtocolConfig
	MaxBytes int64 // zero uses the format's limit
	// NewCheckpoint explicitly discards the current selection before choosing again.
	NewCheckpoint bool
	// Exclude lists manifest digests refused by the execution importer.
	Exclude []string
	// CheckSelection applies local operator policy before any state is transferred.
	CheckSelection func(*VerifiedCheckpoint, uint64) error // previous height, if known on explicit replacement
	Progress       func(cached, transferred, total int64)
	// ActivationDir overrides the adjacent download cache for an offline read of a catalog entry.
	ActivationDir string
	// A watch run binds the prefix to the same pinned inputs and catalog.
	prefix       *verifiedPrefix
	history      activationSource
	fallback     activationSource
	source       string
	storeHistory func(uint64, []byte) error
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
	Pin        *RestorePin
	activation activationSource
}

// Activation returns the checkpoint's activation or a single earlier archive
// record. Consumers verify it again when they replay or install the history.
func (v *VerifiedCheckpoint) Activation(epoch uint64) ([]byte, error) {
	return v.activation(epoch)
}

const activationArchive = "activations"

func archivedActivation(dir string) activationSource {
	return func(epoch uint64) ([]byte, error) {
		return ReadFileBounded(filepath.Join(dir, activationName(epoch)), MaxActivationBytes)
	}
}

func downloadArchive(dir string) string {
	return dir + ".activations"
}

// ReadCheckpointPin verifies the metadata needed to restore and gets the certified block
// hash and BodyID. The caller still has to run the execution importer on state/.
func ReadCheckpointPin(dir string, opt CheckpointOptions) (*VerifiedCheckpoint, error) {
	dir, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	d, err := openSeedDir(dir)
	if err != nil {
		return nil, err
	}
	defer d.Close()
	if opt.history == nil {
		archive := opt.ActivationDir
		if archive == "" {
			archive = downloadArchive(dir)
			// A catalog entry can also be opened directly. A download's own
			// cache takes precedence even when its name is a digest.
			if _, err := os.Lstat(archive); errors.Is(err, os.ErrNotExist) && validCheckpointDigest(filepath.Base(dir)) {
				archive = filepath.Join(filepath.Dir(dir), activationArchive)
			}
		}
		opt.history = archivedActivation(archive)
	}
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
		if int64(len(b)) != f.Size || !strings.EqualFold(sum(b), f.SHA256) {
			return nil, refuse("%s does not match its manifest size and digest", f.Name)
		}
		files[f.Name] = b
	}
	v, pin, err := verifyCheckpointEvidence(raw, m, files, opt)
	if err != nil {
		return nil, err
	}
	return &VerifiedCheckpoint{Verified: v, Pin: pin, activation: checkpointSource(v, opt.history)}, nil
}

// FetchCheckpoint selects the newest certified checkpoint listed at source and downloads
// its files. Once selected, retries use that same manifest, even if the index has moved.
// The output directory appears only after every file has been checked.
func FetchCheckpoint(ctx context.Context, source, out string, opt CheckpointOptions) (*VerifiedCheckpoint, error) {
	if len(opt.Exclude) > maxCheckpointVersions {
		return nil, refuse("at most %d refused checkpoint digests can be excluded", maxCheckpointVersions)
	}
	for _, digest := range opt.Exclude {
		if !validCheckpointDigest(digest) {
			return nil, refuse("invalid excluded checkpoint digest %q", digest)
		}
	}
	if _, err := normalize(source); err != nil {
		return nil, err
	}
	source = strings.TrimRight(strings.TrimSpace(source), "/")
	out, err := filepath.Abs(out)
	if err != nil {
		return nil, err
	}
	lock, err := lockCheckpoint(out + ".download.lock")
	if err != nil {
		return nil, err
	}
	defer lock.Close()
	stage := out + ".download"
	dir := downloadArchive(out)
	opt.history = archivedActivation(dir)
	var previousHeight uint64
	if opt.NewCheckpoint {
		previousHeight, err = resetCheckpointSelection(out, stage, opt)
		if err != nil {
			return nil, err
		}
	}
	c := checkpointClient(30 * time.Second)
	defer c.CloseIdleConnections()
	opt.source = source + "/" + activationArchive
	opt.fallback = func(epoch uint64) ([]byte, error) {
		return get(ctx, c, opt.source, activationName(epoch), MaxActivationBytes)
	}
	opt.storeHistory = storeHistory(dir, 0o700, 0o600)
	if current, err := openSeedDir(out); !errors.Is(err, os.ErrNotExist) {
		if err != nil {
			return nil, err
		}
		defer current.Close()
		v, err := readCheckpointPin(current, opt)
		if err != nil {
			return nil, err
		}
		if opt.CheckSelection != nil {
			if err := opt.CheckSelection(v, 0); err != nil {
				return nil, err
			}
		}
		if v.Pin.RootEpoch > 2 {
			if err := syncDirectory(dir); err != nil {
				return nil, err
			}
		}
		return v, walkCheckpointState(current, out, v.Manifest, opt.Progress, nil)
	}

	return fetchCheckpointStage(ctx, c, source, out, stage, opt, previousHeight)
}

func resetCheckpointSelection(out, stage string, opt CheckpointOptions) (uint64, error) {
	var height uint64
	var complete bool
	opt.MaxBytes = 0 // The new download budget does not affect the old height.
	for _, path := range []string{stage, out} {
		d, err := openSeedDir(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return 0, err
		}
		if v, err := readCheckpointPin(d, opt); err == nil {
			height = v.Manifest.ExecutionCheckpoint.Height
		} else if path == out && !checkpointOutput(d) {
			d.Close()
			return 0, refuse("cannot identify %s as a checkpoint directory", out)
		}
		d.Close()
		complete = path == out
	}
	if err := dropCheckpointStage(stage); err != nil {
		return 0, err
	}
	if complete {
		// A partial deletion can leave only an uncommitted stage, never a
		// completed output with missing files.
		if err := os.Rename(out, stage); err != nil {
			return 0, err
		}
		if err := dropCheckpointStage(stage); err != nil {
			return 0, err
		}
	}
	return height, nil
}

func checkpointOutput(d *seedDir) bool {
	// An explicit reset may discard damaged local evidence. Require a
	// checkpoint-specific file or format before removing an existing --out.
	if evidence, _, err := d.openRegular(CheckpointEvidence, maxCheckpointFileBytes); err == nil {
		evidence.Close()
		return true
	}
	raw, err := d.read(ManifestName, MaxManifestBytes)
	if err != nil {
		return false
	}
	m, err := decodeManifest(raw)
	return err == nil && m.Format == CheckpointFormat
}

func dropCheckpointStage(stage string) error {
	if err := os.Remove(filepath.Join(stage, ManifestName)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return os.RemoveAll(stage)
}

func fetchCheckpointStage(ctx context.Context, c *http.Client, source, out, stage string, opt CheckpointOptions, previousHeight uint64) (*VerifiedCheckpoint, error) {
	var v *VerifiedCheckpoint
	staged, err := openSeedDir(stage)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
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
	}
	if opt.CheckSelection != nil {
		if err := opt.CheckSelection(v, previousHeight); err != nil {
			return nil, err
		}
	}
	if _, err := os.Lstat(filepath.Join(stage, ManifestName)); errors.Is(err, os.ErrNotExist) {
		if err := os.RemoveAll(stage); err != nil {
			return nil, err
		}
		var total int64
		for _, f := range v.Manifest.Files {
			total += f.Size
		}
		if err := checkCheckpointSpace(filepath.Dir(out), total); err != nil {
			return nil, err
		}
		if err := mkdirCheckpoint(stage, 0o700); err != nil {
			return nil, err
		}
		for _, f := range v.Manifest.Files[:v.Manifest.evidenceCount()] {
			b := v.Files[f.Name]
			if err := writeCheckpointFile(filepath.Join(stage, f.Name), 0, func(w io.Writer) error {
				_, err := w.Write(b)
				return err
			}); err != nil {
				return nil, err
			}
		}
		if err := writeCheckpointFile(filepath.Join(stage, ManifestName), 0, func(w io.Writer) error {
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
	if err := walkCheckpointState(staged, stage, v.Manifest, opt.Progress, func(f File) error {
		return fetchCheckpointFile(ctx, c, base, filepath.Join(stage, f.Name), f)
	}); err != nil {
		var missing checkpointMissing
		if errors.As(err, &missing) {
			return nil, fmt.Errorf("checkpoint %s is unavailable from this source: %w; retry with another --seed-url (--from for seed fetch) that still has it, or use --new-checkpoint to start over", v.ManifestDigest, err)
		}
		return nil, err
	}
	if err := syncDirectory(filepath.Join(stage, CheckpointState)); err != nil {
		return nil, err
	}
	if v.Pin.RootEpoch > 2 {
		if err := syncDirectory(downloadArchive(out)); err != nil {
			return nil, err
		}
	}
	if err := publishLocked(stage, out, false); err != nil {
		return nil, err
	}
	return v, syncDirectory(filepath.Dir(out))
}

// A cache hit must pass the same checks as a fresh record. Only replace it
// after its replacement has passed the ordered verification.
func (opt CheckpointOptions) verifyActivation(epoch uint64, check func([]byte) error) error {
	raw, err := opt.history(epoch)
	if err == nil {
		err = check(raw)
	}
	if err == nil || opt.fallback == nil {
		return err
	}
	raw, err = opt.fallback(epoch)
	if err == nil && (len(raw) == 0 || len(raw) > MaxActivationBytes) {
		err = refuse("invalid activation size %d", len(raw))
	}
	if err == nil {
		err = check(raw)
	}
	if err != nil {
		return fmt.Errorf("activation %s from %s: %w", activationName(epoch), opt.source, err)
	}
	if err := opt.storeHistory(epoch, raw); err != nil {
		return fmt.Errorf("saving verified activation for epoch %d: %w", epoch, err)
	}
	return nil
}

func storeHistory(dir string, dirMode, fileMode os.FileMode) func(uint64, []byte) error {
	return func(epoch uint64, raw []byte) error {
		path := filepath.Join(dir, activationName(epoch))
		if err := mkdirCheckpoint(dir, dirMode); err != nil {
			return err
		}
		return writeCheckpointFile(path, fileMode, func(w io.Writer) error {
			_, err := w.Write(raw)
			return err
		})
	}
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
	type candidate struct {
		base, digest string
		raw          []byte
		height       uint64
	}
	var candidates []candidate
	var rejected []error
	for _, digest := range index.Checkpoints {
		if slices.Contains(opt.Exclude, digest) {
			continue
		}
		base := source + "/" + digest
		raw, err := get(ctx, c, base, ManifestName, MaxManifestBytes)
		if err != nil {
			var limited httpRateLimited
			if errors.As(err, &limited) {
				return nil, fmt.Errorf("checkpoint %s: %w", digest, err)
			}
			rejected = append(rejected, fmt.Errorf("checkpoint %s: %w", digest, err))
			continue
		}
		if ManifestDigest(raw) != digest {
			rejected = append(rejected, refuse("checkpoint %s: manifest digest differs from its index entry", digest))
			continue
		}
		m, err := decodeCheckpointManifest(raw, opt.byteLimit())
		if err != nil {
			rejected = append(rejected, fmt.Errorf("checkpoint %s: %w", digest, err))
			continue
		}
		candidates = append(candidates, candidate{base, digest, raw, m.ExecutionCheckpoint.Height})
	}
	// The signature and the header must authenticate the advertised height before a
	// candidate can win. Older entries need only their manifests on a successful fetch.
	sort.SliceStable(candidates, func(i, j int) bool { return candidates[i].height > candidates[j].height })
	for _, entry := range candidates {
		v, err := readCheckpointEvidence(entry.raw, opt, func(f File) ([]byte, error) {
			return get(ctx, c, entry.base, f.Name, f.Size)
		})
		if err == nil {
			return v, nil
		}
		var limited httpRateLimited
		if errors.As(err, &limited) {
			return nil, fmt.Errorf("checkpoint %s: %w", entry.digest, err)
		}
		rejected = append(rejected, fmt.Errorf("checkpoint %s: %w", entry.digest, err))
	}
	if len(rejected) == 0 {
		return nil, refuse("this catalog only offers previously refused checkpoints; use another --seed-url (--from for seed fetch)")
	}
	return nil, refuse("no checkpoint in the index verified: %w", errors.Join(rejected...))
}

func walkCheckpointState(dir *seedDir, path string, m *Manifest, progress func(int64, int64, int64), repair func(File) error) error {
	state, err := dir.openState()
	if err != nil {
		return err
	}
	defer state.Close()
	files := m.Files[m.evidenceCount():]
	var total, cached, transferred int64
	var missing []File
	for _, f := range files {
		total += f.Size
		name, _ := checkpointStateFile(f.Name)
		r, _, err := state.openRegular(name, f.Size)
		if err == nil {
			err = copyCheckpointFile(io.Discard, r, f)
			r.Close()
		}
		if err != nil {
			if repair == nil {
				return fmt.Errorf("checkpoint file %s: %w", f.Name, err)
			}
			missing = append(missing, f)
			continue
		}
		cached += f.Size
	}
	if err := checkCheckpointSpace(path, total-cached); err != nil {
		return err
	}
	if progress != nil {
		progress(cached, transferred, total)
	}
	for _, f := range missing {
		if err := repair(f); err != nil {
			return fmt.Errorf("checkpoint file %s: %w", f.Name, err)
		}
		transferred += f.Size
		if progress != nil {
			progress(cached, transferred, total)
		}
	}
	return nil
}

type checkpointMissing string

func (e checkpointMissing) Error() string { return string(e) }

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
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone {
		return checkpointMissing(fmt.Sprintf("%s: %s", req.URL, resp.Status))
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: %s", req.URL, resp.Status)
	}
	if resp.ContentLength >= 0 && resp.ContentLength != f.Size {
		return refuse("%s: HTTP size %d differs from manifest size %d", f.Name, resp.ContentLength, f.Size)
	}
	return writeCheckpointFile(out, 0, func(w io.Writer) error {
		return copyCheckpointFile(w, resp.Body, f)
	})
}

func checkpointClient(idle time.Duration) *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.ResponseHeaderTimeout = idle
	c := defaultClient()
	c.Transport = checkpointTransport{transport, idle}
	c.Timeout = 0
	return c
}

type checkpointTransport struct {
	*http.Transport
	idle time.Duration
}

func (t checkpointTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	// Public checkpoint catalogs can have hundreds of small evidence files.
	// Respect a mirror's request limit without discarding the evidence received
	// by the caller so far. Limit retries to this request and never retry early
	// when a mirror asks for a longer pause than the local retry budget.
	const maxRetries = 3
	const maxDelay = 30 * time.Second
	for attempt := 0; ; attempt++ {
		resp, err := t.roundTrip(req)
		if err != nil || resp.StatusCode != http.StatusTooManyRequests || req.Method != http.MethodGet || attempt == maxRetries {
			return resp, err
		}
		delay := time.Second << attempt
		if retryAfter := resp.Header.Get("Retry-After"); retryAfter != "" {
			if seconds, err := strconv.ParseUint(retryAfter, 10, 64); err == nil {
				if seconds > uint64(maxDelay/time.Second) {
					return resp, nil
				}
				delay = max(delay, time.Duration(seconds)*time.Second)
			} else if when, err := http.ParseTime(retryAfter); err == nil {
				delay = max(delay, time.Until(when))
			}
		}
		if delay > maxDelay {
			return resp, nil
		}
		resp.Body.Close()
		timer := time.NewTimer(delay)
		select {
		case <-timer.C:
		case <-req.Context().Done():
			timer.Stop()
			return nil, req.Context().Err()
		}
	}
}

func (t checkpointTransport) roundTrip(req *http.Request) (*http.Response, error) {
	ctx, cancel := context.WithCancelCause(req.Context())
	resp, err := t.Transport.RoundTrip(req.WithContext(ctx))
	if err != nil {
		cancel(nil)
		return nil, err
	}
	resp.Body = &checkpointBody{ReadCloser: resp.Body, ctx: ctx, cancel: cancel, idle: t.idle}
	return resp, nil
}

type checkpointBody struct {
	io.ReadCloser
	ctx    context.Context
	cancel context.CancelCauseFunc
	idle   time.Duration
}

func (b *checkpointBody) Read(p []byte) (int, error) {
	timer := time.AfterFunc(b.idle, func() { b.cancel(errors.New("checkpoint HTTP transfer stalled")) })
	n, err := b.ReadCloser.Read(p)
	timer.Stop()
	if err != nil && context.Cause(b.ctx) != nil {
		return n, context.Cause(b.ctx)
	}
	return n, err
}

func (b *checkpointBody) Close() error {
	defer b.cancel(nil)
	return b.ReadCloser.Close()
}

func lockCheckpoint(path string) (*os.File, error) {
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
	return os.NewFile(uintptr(fd), path), nil
}

func mkdirCheckpoint(path string, mode os.FileMode) error {
	mkdirErr := os.Mkdir(path, mode)
	if mkdirErr != nil && !errors.Is(mkdirErr, os.ErrExist) {
		return mkdirErr
	}
	d, err := openSeedDir(path)
	if err != nil {
		return err
	}
	defer d.Close()
	if mkdirErr == nil {
		return unix.Fchmod(d.fd, uint32(mode.Perm()))
	}
	return nil
}

// A zero mode preserves the caller's umask. A nonzero mode is applied to the
// temporary file before sync and rename, so readers only see the final mode.
func writeCheckpointFile(path string, mode os.FileMode, write func(io.Writer) error) error {
	partial := filepath.Join(filepath.Dir(path), ".partial-"+filepath.Base(path))
	if err := os.Remove(partial); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	createMode := os.FileMode(0o600)
	if mode == 0 {
		createMode = 0o644
	}
	f, err := os.OpenFile(partial, os.O_WRONLY|os.O_CREATE|os.O_EXCL, createMode)
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(partial) }()
	if err := write(f); err != nil {
		f.Close()
		return err
	}
	if mode != 0 {
		if err := f.Chmod(mode); err != nil {
			f.Close()
			return err
		}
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
