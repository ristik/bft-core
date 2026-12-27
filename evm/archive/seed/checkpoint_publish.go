package seed

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/unicitynetwork/bft-core/core/archive"
)

const (
	publisherWork         = ".checkpoint-publisher-work"
	publisherStage        = "stage"
	publisherTrash        = "retiring"
	publisherOwned        = ".checkpoint-publisher-owned"
	publisherRetired      = ".checkpoint-retired"
	checkpointReaderGrace = 6 * time.Hour
)

// NewPublisher keeps a verified activation prefix across publications in one
// watch loop. Its pinned inputs and catalog must stay fixed for its lifetime.
func NewPublisher(opt CheckpointOptions) CheckpointOptions {
	opt.prefix = &verifiedPrefix{}
	return opt
}

// PublishCheckpoint builds an immutable generation for a static HTTP directory. maxHeight
// is the caller's bound for persisted finality. export must create the supplied state path
// with the execution client's read-only exporter and refuses if it cannot export that height.
func PublishCheckpoint(ctx context.Context, in ExportInput, opt CheckpointOptions, maxHeight uint64, out string, keep int,
	export func(ctx context.Context, height uint64, path string, lock *os.File) error,
) (*VerifiedCheckpoint, error) {
	if in.ActivationDir != "" && in.FetchActivation != nil {
		return nil, refuse("give only one activation source")
	}
	if keep < 1 || keep > maxCheckpointVersions {
		return nil, refuse("keep must be within 1..%d", maxCheckpointVersions)
	}
	if maxHeight < 2 || in.Ureth == nil {
		return nil, refuse("publishing requires a finalized execution height and the replica's execution RPC")
	}
	if err := mkdirCheckpoint(out, 0o755); err != nil {
		return nil, err
	}
	lock, err := lockCheckpoint(filepath.Join(out, ".publish.lock"))
	if err != nil {
		return nil, err
	}
	defer lock.Close()
	index := checkpointIndex{Format: checkpointIndexFormat}
	if raw, err := ReadFileBounded(filepath.Join(out, checkpointIndexName), maxCheckpointIndex); err == nil {
		index, err = decodeCheckpointIndex(raw)
		if err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	work := filepath.Join(out, publisherWork)
	if err := preparePublisherWork(work); err != nil {
		return nil, err
	}
	stage := filepath.Join(work, publisherStage)
	if err := reconcilePublisher(out, work, index, time.Now()); err != nil {
		return nil, err
	}
	tip, err := seedArchiveTip(ctx, in.ArchiveDir, 2, maxHeight)
	if err != nil {
		return nil, err
	}
	historyDir := filepath.Join(out, activationArchive)
	opt.history = archivedActivation(historyDir)
	opt.storeHistory = storeHistory(historyDir, 0o755, 0o644)
	opt.source = "the replica archive"
	opt.fallback = func(epoch uint64) ([]byte, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if in.FetchActivation != nil {
			return in.FetchActivation(ctx, epoch)
		}
		if in.ActivationDir != "" {
			return archivedActivation(in.ActivationDir)(epoch)
		}
		store, err := archive.Open(in.ArchiveDir)
		if err != nil {
			return nil, err
		}
		return store.GetBundle(archive.BundleRequest{Context: tip.Request.Context, Epoch: epoch})
	}
	if in.FetchActivation != nil {
		opt.source = "the Q3 root RPC"
	} else if in.ActivationDir != "" {
		opt.source = in.ActivationDir
	}
	if p := opt.prefix; p != nil && p.lineage != nil {
		sizes, err := archiveSizes(historyDir, p.lineage.Tip())
		if err != nil || !slices.Equal(sizes, p.sizes) {
			*p = verifiedPrefix{}
		}
	}
	// Avoid rewriting a large state export if the replica has not advanced since publication.
	var last *VerifiedCheckpoint
	if len(index.Checkpoints) > 0 {
		last, err = ReadCheckpointPin(filepath.Join(out, index.Checkpoints[0]), opt)
		if err != nil {
			return nil, fmt.Errorf("checking the last publication: %w", err)
		}
	}
	checkpoint, err := buildPublishEvidence(in, opt, tip)
	if err != nil {
		return nil, err
	}
	if epoch := checkpoint.Pin.RootEpoch; epoch > 1 {
		sizes, err := archiveSizes(historyDir, epoch)
		if err != nil {
			return nil, err
		}
		if p := opt.prefix; p != nil && p.lineage != nil && p.lineage.Tip() <= epoch {
			p.sizes = sizes[:p.lineage.Tip()-1]
		}
		if err := syncDirectory(historyDir); err != nil {
			return nil, err
		}
	}
	if last != nil && last.Manifest.ExecutionCheckpoint.Height >= checkpoint.Manifest.ExecutionCheckpoint.Height {
		return last, nil
	}

	if err := checkCheckpointSpace(out, opt.byteLimit()); err != nil {
		return nil, err
	}
	if err := os.Mkdir(stage, 0o700); err != nil {
		return nil, err
	}
	defer os.RemoveAll(stage)
	if err := writePublisherMarker(filepath.Join(stage, publisherOwned), publisherOwned); err != nil {
		return nil, err
	}
	if err := syncDirectory(stage); err != nil {
		return nil, err
	}
	if err := syncDirectory(work); err != nil {
		return nil, err
	}
	state := filepath.Join(stage, CheckpointState)
	if err := export(ctx, checkpoint.Manifest.ExecutionCheckpoint.Height, state, lock); err != nil {
		return nil, err
	}
	if err := finishCheckpointPublication(ctx, stage, checkpoint, opt.byteLimit()); err != nil {
		return nil, err
	}
	digest := checkpoint.ManifestDigest
	generation := filepath.Join(out, digest)
	if err := publishLocked(stage, generation, false); err != nil {
		return nil, err
	}
	if err := syncDirectory(out); err != nil {
		return nil, err
	}
	versions := append([]string{digest}, index.Checkpoints...)
	index.Checkpoints = versions[:min(len(versions), keep)]
	if err := writeCheckpointFile(filepath.Join(out, checkpointIndexName), 0o644, func(w io.Writer) error {
		return json.NewEncoder(w).Encode(index)
	}); err != nil {
		return nil, err
	}
	if err := syncDirectory(out); err != nil {
		return nil, err
	}
	if err := reconcilePublisher(out, work, index, time.Now()); err != nil {
		return checkpoint, fmt.Errorf("checkpoint published but retention failed: %w", err)
	}
	return checkpoint, syncDirectory(out)
}

func archiveSizes(dir string, through uint64) ([]int64, error) {
	var sizes []int64
	for epoch := uint64(2); epoch <= through; epoch++ {
		file, err := os.Lstat(filepath.Join(dir, activationName(epoch)))
		if err != nil || !file.Mode().IsRegular() || file.Size() == 0 || file.Size() > MaxActivationBytes {
			return nil, refuse("missing or invalid archive record %s", activationName(epoch))
		}
		sizes = append(sizes, file.Size())
	}
	return sizes, nil
}

func buildPublishEvidence(in ExportInput, opt CheckpointOptions, tip *ArchiveTip) (*VerifiedCheckpoint, error) {
	in.checkpoint = true
	verified, err := exportEvidence(in, tip)
	if err != nil {
		return nil, err
	}
	height, err := tip.Height()
	if err != nil {
		return nil, err
	}
	m, files := verified.Manifest, verified.Files
	m.Format = CheckpointFormat
	m.ExecutionCheckpoint = &ExecutionCheckpoint{Height: height}
	m.Ureth.Mode = "checkpoint"
	appendEvidence := func(name string, data []byte) {
		files[name] = data
		m.Files = append(m.Files, File{Name: name, Size: int64(len(data)), SHA256: sum(data)})
	}
	appendEvidence(CheckpointEvidence, tip.Evidence)
	var result *VerifiedCheckpoint
	baseFiles := len(m.Files)
	verify := func(current []byte) error {
		if m.Checkpoint.RootEpoch > 1 {
			m.Files = m.Files[:baseFiles]
			appendEvidence(activationName(m.Checkpoint.RootEpoch), current)
		}
		raw, err := m.Encode()
		if err != nil {
			return err
		}
		v, pin, err := verifyCheckpointEvidence(raw, m, files, opt)
		if err != nil {
			return err
		}
		result = &VerifiedCheckpoint{Verified: v, Pin: pin, activation: checkpointSource(v, opt.history)}
		return nil
	}
	if m.Checkpoint.RootEpoch == 1 {
		err = verify(nil)
	} else {
		err = opt.verifyActivation(m.Checkpoint.RootEpoch, verify)
	}
	return result, err
}

func finishCheckpointPublication(ctx context.Context, dir string, v *VerifiedCheckpoint, limit int64) error {
	statePath := filepath.Join(dir, CheckpointState)
	state, err := openSeedDir(statePath)
	if err != nil {
		return err
	}
	defer state.Close()
	contents, err := os.ReadDir(statePath)
	if err != nil {
		return err
	}
	var total int64
	for _, f := range v.Manifest.Files {
		total += f.Size
	}
	if len(contents) > maxCheckpointFiles-len(v.Manifest.Files) {
		return refuse("execution export exceeds the file count limit")
	}
	for _, item := range contents {
		if err := ctx.Err(); err != nil {
			return err
		}
		name := CheckpointState + "/" + item.Name()
		if _, ok := checkpointStateFile(name); !ok {
			return refuse("invalid execution export filename %q", name)
		}
		f, stat, err := state.openRegular(item.Name(), maxCheckpointFileBytes)
		if err != nil {
			return err
		}
		total += stat.Size()
		if total > limit {
			f.Close()
			return refuse("execution export exceeds the %d byte limit", limit)
		}
		h := sha256.New()
		n, err := io.Copy(h, io.LimitReader(f, stat.Size()+1))
		if err == nil {
			err = f.Chmod(0o644)
		}
		if err == nil {
			err = f.Sync()
		}
		f.Close()
		if err != nil || n != stat.Size() {
			return refuse("reading unpublished export file %s: read %d of %d bytes: %v", name, n, stat.Size(), err)
		}
		v.Manifest.Files = append(v.Manifest.Files, File{Name: name, Size: n, SHA256: hex.EncodeToString(h.Sum(nil))})
	}
	raw, err := v.Manifest.Encode()
	if err != nil {
		return err
	}
	if _, err := decodeCheckpointManifest(raw, limit); err != nil {
		return err
	}
	for _, f := range v.Manifest.Files[:v.Manifest.evidenceCount()] {
		if err := writeCheckpointFile(filepath.Join(dir, f.Name), 0o644, func(w io.Writer) error {
			_, err := w.Write(v.Files[f.Name])
			return err
		}); err != nil {
			return err
		}
	}
	if err := writeCheckpointFile(filepath.Join(dir, ManifestName), 0o644, func(w io.Writer) error { _, err := w.Write(raw); return err }); err != nil {
		return err
	}
	for _, d := range []string{statePath, dir} {
		if err := os.Chmod(d, 0o755); err != nil {
			return err
		}
		if err := syncDirectory(d); err != nil {
			return err
		}
	}
	v.ManifestRaw, v.ManifestDigest = raw, ManifestDigest(raw)
	return nil
}

// The lock is also inherited by the exporter. Even if its parent is killed, another
// publisher cannot reclaim the stage while that exporter is still writing it.
func preparePublisherWork(path string) error {
	if err := mkdirCheckpoint(path, 0o700); err != nil {
		return err
	}
	d, err := openSeedDir(path)
	if err != nil {
		return err
	}
	defer d.Close()
	if !markedPublisherDir(d) {
		entries, err := os.ReadDir(path)
		if err != nil {
			return err
		}
		// A kill before the marker is complete can leave only its temporary file.
		if len(entries) > 1 || (len(entries) == 1 && entries[0].Name() != ".partial-"+publisherOwned) {
			return refuse("publisher work directory %s is already in use", path)
		}
		if err := writePublisherMarker(filepath.Join(path, publisherOwned), publisherOwned); err != nil {
			return err
		}
		if err := syncDirectory(filepath.Dir(path)); err != nil {
			return err
		}
	}
	for _, name := range []string{publisherStage, publisherTrash} {
		if err := os.RemoveAll(filepath.Join(path, name)); err != nil {
			return err
		}
	}
	return syncDirectory(path)
}

func writePublisherMarker(path, content string) error {
	return writeCheckpointFile(path, 0o600, func(w io.Writer) error {
		_, err := io.WriteString(w, content)
		return err
	})
}

func markedPublisherDir(d *seedDir) bool {
	mark, err := d.read(publisherOwned, int64(len(publisherOwned)))
	return err == nil && string(mark) == publisherOwned
}

func reconcilePublisher(out, work string, index checkpointIndex, now time.Time) error {
	entries, err := os.ReadDir(out)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		digest := entry.Name()
		if !entry.IsDir() || !validCheckpointDigest(digest) || slices.Contains(index.Checkpoints, digest) {
			continue
		}
		path := filepath.Join(out, digest)
		if err := retireCheckpoint(path, filepath.Join(work, publisherTrash), digest, now); err != nil {
			return err
		}
	}
	return syncDirectory(out)
}

func retireCheckpoint(path, trash, digest string, now time.Time) error {
	d, err := openSeedDir(path)
	if err != nil {
		return err
	}
	defer d.Close()
	if !markedPublisherDir(d) {
		return nil
	}
	raw, err := d.read(ManifestName, MaxManifestBytes)
	if err != nil || ManifestDigest(raw) != digest {
		return refuse("unindexed publisher directory %s does not match its manifest", path)
	}
	f, stat, err := d.openRegular(publisherRetired, 0)
	if errors.Is(err, os.ErrNotExist) {
		if err := writePublisherMarker(filepath.Join(path, publisherRetired), ""); err != nil {
			return err
		}
		return syncDirectory(path)
	}
	if err != nil {
		return err
	}
	f.Close()
	if now.Sub(stat.ModTime()) < checkpointReaderGrace {
		return nil
	}
	// Rename before removing anything. A kill during recursive removal leaves
	// only the marked work directory's trash, which is safe to remove on retry.
	if err := os.Rename(path, trash); err != nil {
		return err
	}
	if err := syncDirectory(filepath.Dir(path)); err != nil {
		return err
	}
	if err := syncDirectory(filepath.Dir(trash)); err != nil {
		return err
	}
	return os.RemoveAll(trash)
}
