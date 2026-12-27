package seed

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	gethtypes "github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-go-base/types"
	"golang.org/x/sys/unix"

	"github.com/unicitynetwork/bft-core/core/archive"
	utb "github.com/unicitynetwork/bft-core/core/trustbase"
	"github.com/unicitynetwork/bft-core/evm/archive"
	"github.com/unicitynetwork/bft-core/internal/testutils/certifiedchain"
)

func checkpointHeader(height uint64) *gethtypes.Header {
	h := &gethtypes.Header{Number: new(big.Int).SetUint64(height), ParentHash: common.Hash{5}, Root: common.Hash{7}, Difficulty: big.NewInt(0)}
	if height > 1 {
		h.ParentHash = checkpointHeader(height - 1).Hash()
	}
	return h
}

func checkpointFixture(t *testing.T, height uint64) (*Manifest, map[string][]byte, CheckpointOptions) {
	t.Helper()
	chain := certifiedchain.New(t, 5, 0)
	header := checkpointHeader(height)
	raw, err := rlp.EncodeToBytes(header)
	require.NoError(t, err)
	ir := chain.InputRecord(0)
	ir.RoundNumber, ir.Hash, ir.BlockHash = height, header.Root.Bytes(), header.Hash().Bytes()
	tr := certifiedchain.Technical(height)
	uc := chain.Certify(chain.Signer, ir, tr, 4+height)
	uc.UnicitySeal.NetworkID = chain.TrustBase.NetworkID
	uc.UnicitySeal.Signatures = nil
	require.NoError(t, uc.UnicitySeal.Sign(chain.TrustBase.RootNodes[0].NodeID, chain.Signer))
	ucRaw, err := types.Cbor.Marshal(uc)
	require.NoError(t, err)
	trRaw, err := types.Cbor.Marshal(tr)
	require.NoError(t, err)
	evidence, err := (archive.BaseEvidence{Header: raw, RootInput: []byte("root input"), UC: ucRaw, TR: trRaw}).Encode()
	require.NoError(t, err)
	entry, err := utb.BuildUnsigned(nil, utb.FromProjection(chain.TrustBase))
	require.NoError(t, err)
	entryRaw, err := entry.MarshalCBOR()
	require.NoError(t, err)
	utbRaw, err := types.EncodeTrustBaseBundle([][]byte{entryRaw})
	require.NoError(t, err)
	bundle, err := types.DecodeTrustBaseBundle(utbRaw, types.TrustBaseLimits{MaxBytes: len(utbRaw), MaxEntries: 8})
	require.NoError(t, err)
	pin, err := entry.EntryID()
	require.NoError(t, err)
	m, files := assemble(bundle, pin, utbRaw, ucRaw, trRaw, uc, pin, time.Unix(1, 0))
	m.Format = CheckpointFormat
	m.ExecutionCheckpoint = &ExecutionCheckpoint{Height: height}
	for _, f := range []struct{ name, content string }{
		{CheckpointEvidence, string(evidence)}, {"state/manifest.json", "opaque execution manifest"}, {"state/state-00000000.bin", "opaque state"},
	} {
		data := []byte(f.content)
		m.Files = append(m.Files, File{Name: f.name, Size: int64(len(data)), SHA256: sum(data)})
		files[f.name] = data
	}
	return m, files, CheckpointOptions{Pins: Pins{GenesisID: pin, ShardConf: chain.Full}, Genesis: chain.TrustBase}
}

func TestCheckpointManifestDoesNotGrowWithActivationCount(t *testing.T) {
	m, _, _ := checkpointFixture(t, 3)
	m.Files = append(m.Files[:len(PayloadFiles)+1], append([]File{{Name: activationName(2), Size: 45000, SHA256: sum([]byte("fixture"))}}, m.Files[len(PayloadFiles)+1:]...)...)
	var first int
	for epoch := uint64(2); epoch <= 2000; epoch++ {
		m.Checkpoint.RootEpoch = epoch
		m.Network.UTBTipEpoch = epoch
		m.Files[len(PayloadFiles)+1].Name = activationName(epoch)
		raw, err := m.Encode()
		require.NoError(t, err)
		got, err := decodeCheckpointManifest(raw, maxCheckpointBytes)
		require.NoError(t, err)
		require.Equal(t, len(PayloadFiles)+2, got.evidenceCount())
		if epoch == 2 {
			first = len(raw)
		}
		require.LessOrEqual(t, len(raw)-first, 9, "only decimal epoch digits grow")
	}
	m.Checkpoint.RootEpoch = 26281
	m.Files[len(PayloadFiles)+1].Name = activationName(26281)
	raw, err := m.Encode()
	require.NoError(t, err)
	_, err = decodeCheckpointManifest(raw, maxCheckpointBytes)
	require.NoError(t, err)
	m.Format = "unicity.seed.v2"
	raw, err = m.Encode()
	require.NoError(t, err)
	_, err = decodeCheckpointManifest(raw, maxCheckpointBytes)
	require.Error(t, err)
}

func BenchmarkCheckpointManifest(b *testing.B) {
	for _, epoch := range []uint64{2, 2000, 26281} {
		b.Run(activationName(epoch), func(b *testing.B) {
			m := &Manifest{Format: CheckpointFormat, ExecutionCheckpoint: &ExecutionCheckpoint{Height: 2}}
			m.Checkpoint.RootEpoch = epoch
			m.Network.UTBTipEpoch = epoch
			for _, name := range []string{UTBFile, TipUCFile, TipTRFile, CheckpointEvidence, activationName(epoch), "state/manifest.json"} {
				m.Files = append(m.Files, File{Name: name, Size: 45000, SHA256: sum([]byte("fixture"))})
			}
			raw, err := m.Encode()
			require.NoError(b, err)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, err := decodeCheckpointManifest(raw, maxCheckpointBytes); err != nil {
					b.Fatal(err)
				}
			}
			b.ReportMetric(float64(len(raw)), "manifest-bytes")
		})
	}
}

func TestCheckpointManifestLimitsAndPin(t *testing.T) {
	m, files, opt := checkpointFixture(t, 3)
	raw, err := m.Encode()
	require.NoError(t, err)
	_, err = DecodeManifest(raw)
	require.Error(t, err, "legacy seed tools must not drop execution state")
	_, _, err = verifyCheckpointEvidence(raw, m, files, opt)
	require.NoError(t, err)
	m.ExecutionCheckpoint.Height++
	_, _, err = verifyCheckpointEvidence(raw, m, files, opt)
	require.ErrorContains(t, err, "checkpoint header")
	m.Checkpoint.RootEpoch++
	raw, err = m.Encode()
	require.NoError(t, err)
	_, err = decodeCheckpointManifest(raw, maxCheckpointBytes)
	require.ErrorContains(t, err, "activation-2.cbor")
	m.Checkpoint.RootEpoch--
	m.Files[len(m.Files)-1].Name = "state/../outside"
	raw, err = m.Encode()
	require.NoError(t, err)
	_, err = decodeCheckpointManifest(raw, maxCheckpointBytes)
	require.ErrorContains(t, err, "invalid, duplicate or out of order")
	m.Files[len(m.Files)-1].Name = "state/state-00000000.bin"
	raw, err = m.Encode()
	require.NoError(t, err)
	_, err = decodeCheckpointManifest(raw, 4)
	require.ErrorContains(t, err, "byte limit")
}

func TestCheckpointFetchExcludesPreviouslyRefusedManifests(t *testing.T) {
	dir := t.TempDir()
	var digests []string
	var opt CheckpointOptions
	for _, height := range []uint64{3, 2} {
		manifest, files, options := checkpointFixture(t, height)
		opt = options
		raw, err := manifest.Encode()
		require.NoError(t, err)
		digest := ManifestDigest(raw)
		digests = append(digests, digest)
		files[ManifestName] = raw
		for name, data := range files {
			path := filepath.Join(dir, digest, name)
			require.NoError(t, os.MkdirAll(filepath.Dir(path), 0700))
			require.NoError(t, os.WriteFile(path, data, 0600))
		}
	}
	index, err := json.Marshal(checkpointIndex{Format: checkpointIndexFormat, Checkpoints: digests})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, checkpointIndexName), index, 0600))
	var refusedRequests atomic.Int32
	files := http.FileServer(http.Dir(dir))
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/"+digests[0]+"/") {
			refusedRequests.Add(1)
		}
		files.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)

	opt.Exclude = digests[:1]
	out := filepath.Join(t.TempDir(), "seed")
	v, err := FetchCheckpoint(context.Background(), server.URL, out, opt)
	require.NoError(t, err)
	require.Equal(t, digests[1], v.ManifestDigest)
	require.EqualValues(t, 2, v.Manifest.ExecutionCheckpoint.Height)
	require.Zero(t, refusedRequests.Load())

	opt.Exclude = digests
	out = filepath.Join(t.TempDir(), "seed")
	_, err = FetchCheckpoint(context.Background(), server.URL, out, opt)
	require.ErrorContains(t, err, "only offers previously refused checkpoints")
	require.NoDirExists(t, out+".download")
}

func TestCheckpointFetchResumesTheVerifiedSelection(t *testing.T) {
	old, oldFiles, _ := checkpointFixture(t, 2)
	m, files, opt := checkpointFixture(t, 3)
	oldRaw, err := old.Encode()
	require.NoError(t, err)
	raw, err := m.Encode()
	require.NoError(t, err)
	oldID, id := ManifestDigest(oldRaw), ManifestDigest(raw)
	oldFiles[ManifestName], files[ManifestName] = oldRaw, raw
	index := checkpointIndex{Format: checkpointIndexFormat, Checkpoints: []string{oldID, id}}
	indexRaw, err := json.Marshal(index)
	require.NoError(t, err)
	index.Checkpoints = []string{oldID}
	changedIndex, err := json.Marshal(index)
	require.NoError(t, err)

	var changed atomic.Bool
	var retired atomic.Bool
	var stateManifestReads atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestPath, mirror := strings.CutPrefix(r.URL.Path, "/mirror")
		if requestPath == "/"+checkpointIndexName {
			if changed.Load() {
				_, _ = w.Write(changedIndex)
			} else {
				_, _ = w.Write(indexRaw)
			}
			return
		}
		generation, path, _ := strings.Cut(strings.TrimPrefix(requestPath, "/"), "/")
		if retired.Load() && generation == id && !mirror {
			http.NotFound(w, r)
			return
		}
		payload := files
		if generation == oldID {
			payload = oldFiles
		}
		if path == "state/manifest.json" {
			stateManifestReads.Add(1)
		}
		body := payload[path]
		if path == "state/state-00000000.bin" && !changed.Load() {
			body = []byte(strings.Repeat("?", len(body)))
		}
		_, _ = w.Write(body)
	}))
	t.Cleanup(server.Close)
	out := filepath.Join(t.TempDir(), "seed")
	bad := opt
	bad.Pins.GenesisID[0] ^= 1
	_, err = FetchCheckpoint(context.Background(), server.URL, out, bad)
	require.ErrorContains(t, err, "pinned genesis")
	require.NoDirExists(t, out+".download")
	denied := opt
	denied.CheckSelection = func(v *VerifiedCheckpoint, _ uint64) error {
		require.Equal(t, id, v.ManifestDigest)
		return errors.New("operator pin age policy")
	}
	_, err = FetchCheckpoint(context.Background(), server.URL, out, denied)
	require.ErrorContains(t, err, "operator pin age policy")
	require.Zero(t, stateManifestReads.Load())
	_, err = FetchCheckpoint(context.Background(), server.URL, out, opt)
	require.ErrorContains(t, err, "size and digest")
	require.NoDirExists(t, out)
	require.FileExists(t, filepath.Join(out+".download", "state", ManifestName))
	require.EqualValues(t, 1, stateManifestReads.Load())
	other := filepath.Join(t.TempDir(), "resume-after-retirement")
	_, err = FetchCheckpoint(context.Background(), server.URL, other, opt)
	require.ErrorContains(t, err, "size and digest")
	changed.Store(true)
	v, err := FetchCheckpoint(context.Background(), server.URL, out, opt)
	require.NoError(t, err)
	require.Equal(t, id, v.ManifestDigest)
	require.EqualValues(t, 2, stateManifestReads.Load(), "verified files are reused")
	retired.Store(true)
	_, err = FetchCheckpoint(context.Background(), server.URL, other, opt)
	require.ErrorContains(t, err, "another --seed-url")
	require.ErrorContains(t, err, "--new-checkpoint")
	require.NoDirExists(t, other)
	require.FileExists(t, filepath.Join(other+".download", "state", ManifestName))
	staged, err := ReadCheckpointPin(other+".download", opt)
	require.NoError(t, err)
	require.Equal(t, id, staged.ManifestDigest, "the older catalog entry did not replace the selection")
	v, err = FetchCheckpoint(context.Background(), server.URL+"/mirror", other, opt)
	require.NoError(t, err)
	require.Equal(t, id, v.ManifestDigest)
	require.EqualValues(t, 2, stateManifestReads.Load(), "the alternate mirror reuses the saved files")

	replace := opt
	replace.NewCheckpoint = true
	replace.CheckSelection = func(v *VerifiedCheckpoint, previousHeight uint64) error {
		require.EqualValues(t, 3, previousHeight)
		require.EqualValues(t, 2, v.Manifest.ExecutionCheckpoint.Height)
		return nil
	}
	replacement, err := FetchCheckpoint(context.Background(), server.URL, other, replace)
	require.NoError(t, err)
	require.Equal(t, oldID, replacement.ManifestDigest)
	require.NoDirExists(t, other+".download")
	server.Close()
	v, err = FetchCheckpoint(context.Background(), server.URL, out, opt)
	require.NoError(t, err)
	require.Equal(t, id, v.ManifestDigest)

	// An existing tree is checked on reuse, including its opaque files.
	require.NoError(t, os.WriteFile(filepath.Join(out, "state", "state-00000000.bin"), []byte("bad"), 0o600))
	_, err = FetchCheckpoint(context.Background(), server.URL, out, opt)
	require.ErrorContains(t, err, "size and digest")
}

func TestCheckpointHTTPOnlyTimesOutWhileIdle(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.(http.Flusher).Flush()
		if r.URL.Path == "/stall" {
			<-r.Context().Done()
			return
		}
		for i := 0; i < 6; i++ {
			_, _ = w.Write([]byte("x"))
			w.(http.Flusher).Flush()
			time.Sleep(90 * time.Millisecond)
		}
	}))
	t.Cleanup(srv.Close)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c := checkpointClient(350 * time.Millisecond)
	t.Cleanup(c.CloseIdleConnections)
	slow, err := get(ctx, c, srv.URL, "slow", 6)
	require.NoError(t, err)
	require.Equal(t, "xxxxxx", string(slow))
	resp, err := c.Get(srv.URL + "/stall")
	require.NoError(t, err)
	defer resp.Body.Close()
	_, err = io.ReadAll(resp.Body)
	require.ErrorContains(t, err, "transfer stalled")
}

func TestCheckpointHTTPRespectsRateLimit(t *testing.T) {
	var evidenceRequests, stateRequests atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/evidence":
			if evidenceRequests.Add(1) == 1 {
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
		case "/state/file":
			if stateRequests.Add(1) == 1 {
				w.Header().Set("Retry-After", "2")
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
		case "/later":
			w.Header().Set("Retry-After", "120")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		case "/cancel":
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		_, _ = w.Write([]byte("data"))
	}))
	t.Cleanup(srv.Close)
	c := checkpointClient(time.Second)
	t.Cleanup(c.CloseIdleConnections)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	start := time.Now()
	data, err := get(ctx, c, srv.URL, "evidence", 4)
	require.NoError(t, err)
	require.Equal(t, []byte("data"), data)
	require.EqualValues(t, 2, evidenceRequests.Load())
	require.GreaterOrEqual(t, time.Since(start), time.Second)

	out := filepath.Join(t.TempDir(), "state")
	start = time.Now()
	require.NoError(t, fetchCheckpointFile(ctx, c, srv.URL, out, File{Name: "state/file", Size: 4, SHA256: sum([]byte("data"))}))
	require.EqualValues(t, 2, stateRequests.Load())
	require.GreaterOrEqual(t, time.Since(start), 2*time.Second)
	stored, err := os.ReadFile(out)
	require.NoError(t, err)
	require.Equal(t, []byte("data"), stored)

	// An excessive Retry-After is returned to the caller without retrying.
	_, err = get(ctx, c, srv.URL, "later", 4)
	require.ErrorContains(t, err, "429 Too Many Requests")
	shortCtx, shortCancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer shortCancel()
	_, err = get(shortCtx, c, srv.URL, "cancel", 4)
	require.ErrorIs(t, err, context.DeadlineExceeded)
}

func TestCheckpointCatalogStopsOnTerminalRateLimit(t *testing.T) {
	newest, _, opt := checkpointFixture(t, 3)
	older, _, _ := checkpointFixture(t, 2)
	newRaw, err := newest.Encode()
	require.NoError(t, err)
	oldRaw, err := older.Encode()
	require.NoError(t, err)
	newID, oldID := ManifestDigest(newRaw), ManifestDigest(oldRaw)
	index, err := json.Marshal(checkpointIndex{Format: checkpointIndexFormat, Checkpoints: []string{newID, oldID}})
	require.NoError(t, err)
	for _, stage := range []struct {
		name         string
		limitedPath  string
		wantRequests int64
	}{
		{"manifest", "/" + newID + "/" + ManifestName, 2},
		{"evidence", "/" + newID + "/" + newest.Files[0].Name, 4},
	} {
		t.Run(stage.name, func(t *testing.T) {
			var requests atomic.Int64
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if r.URL.Path == stage.limitedPath {
					w.Header().Set("Retry-After", "120")
					w.WriteHeader(http.StatusTooManyRequests)
					return
				}
				switch r.URL.Path {
				case "/" + checkpointIndexName:
					_, _ = w.Write(index)
				case "/" + newID + "/" + ManifestName:
					_, _ = w.Write(newRaw)
				case "/" + oldID + "/" + ManifestName:
					_, _ = w.Write(oldRaw)
				default:
					http.NotFound(w, r)
				}
			}))
			t.Cleanup(srv.Close)
			client := checkpointClient(time.Second)
			t.Cleanup(client.CloseIdleConnections)
			_, err := newestCheckpoint(context.Background(), client, srv.URL, opt)
			require.ErrorContains(t, err, "429 Too Many Requests")
			require.Equal(t, stage.wantRequests, requests.Load(), "a terminal rate limit stops further requests to this catalog")
		})
	}
}

func TestCheckpointExplicitResetCanDiscardAnUncommittedStage(t *testing.T) {
	out := filepath.Join(t.TempDir(), "seed")
	stage := out + ".download"
	require.NoError(t, os.MkdirAll(filepath.Join(stage, "state"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(stage, "state", "interrupted.bin"), []byte("partial"), 0o600))
	_, err := resetCheckpointSelection(out, stage, CheckpointOptions{})
	require.NoError(t, err)
	require.NoDirExists(t, stage)
	require.NoDirExists(t, out)

	require.NoError(t, os.Mkdir(out, 0o700))
	require.NoError(t, os.Mkdir(filepath.Join(out, "state"), 0o700))
	unrelated := filepath.Join(out, "unexpected.txt")
	require.NoError(t, os.WriteFile(unrelated, []byte("keep"), 0o600))
	_, err = resetCheckpointSelection(out, stage, CheckpointOptions{})
	require.ErrorContains(t, err, "cannot identify")
	require.FileExists(t, unrelated)
}

func checkpointArchiveFixture(t *testing.T, archiveDir string) func(*Manifest, map[string][]byte) {
	t.Helper()
	store, err := archive.OpenWithCoverage(archiveDir, evmarchive.Coverage())
	require.NoError(t, err)
	return func(m *Manifest, files map[string][]byte) {
		t.Helper()
		q := archive.Request{Context: archive.Context{
			NetworkID: types.NetworkID(m.Network.NetworkID), PartitionID: types.PartitionID(m.Checkpoint.PartitionID),
			RootEpoch: m.Checkpoint.RootEpoch, ExecutionIdentity: []byte("fixture"),
			FullShardConfHash: [32]byte{1}, RegistryAddress: [20]byte{2}, RegistryCodeHash: [32]byte{3},
			GenesisCommitment: [32]byte{4}, EVMGenesisHash: [32]byte{5},
		}, BlockHash: common.HexToHash(m.Checkpoint.BlockHash)}
		evidence, err := archive.DecodeBaseEvidence(files[CheckpointEvidence])
		require.NoError(t, err)
		rec := &archive.Record{Header: evidence.Header, Body: []byte("b"), CanonicalRootInput: evidence.RootInput,
			OriginalUC: evidence.UC, OriginalTR: evidence.TR, ResultingUC: files[TipUCFile], ResultingTR: files[TipTRFile], Companion: []byte("c")}
		require.NoError(t, store.Put(q, rec))
	}
}

func TestCheckpointPublisherPublicModesUnderRestrictiveUmask(t *testing.T) {
	// Umask is process-wide. The helper process leaves all other tests' file creation alone.
	const child = "UBFT_CHECKPOINT_PUBLISH_UMASK_TEST"
	if os.Getenv(child) != "1" {
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestCheckpointPublisherPublicModesUnderRestrictiveUmask$")
		cmd.Env = append(os.Environ(), child+"=1")
		output, err := cmd.CombinedOutput()
		require.NoError(t, err, "%s", output)
		return
	}
	previous := unix.Umask(0o022)
	defer unix.Umask(previous)
	first, files, opt := checkpointFixture(t, 2)
	opt.MaxBytes = 1 << 20
	archiveDir := filepath.Join(t.TempDir(), "archive")
	put := checkpointArchiveFixture(t, archiveDir)
	parent, parentFiles, _ := checkpointFixture(t, 1)
	put(parent, parentFiles)
	put(first, files)
	in := ExportInput{GenesisID: opt.Pins.GenesisID, UTBBundle: files[UTBFile], ArchiveDir: archiveDir, Now: time.Unix(1, 0),
		Ureth: func(height uint64, hash string) (*UrethRef, error) {
			return &UrethRef{HeadNumber: height, HeadHash: hash}, nil
		}}
	export := func(_ context.Context, _ uint64, path string, _ *os.File) error {
		require.NoError(t, os.Mkdir(path, 0o700))
		return os.WriteFile(filepath.Join(path, ManifestName), []byte("opaque"), 0o600)
	}
	checkMode := func(path string, want os.FileMode) {
		t.Helper()
		st, err := os.Stat(path)
		require.NoError(t, err)
		require.Equal(t, want, st.Mode().Perm(), "%s", path)
	}
	checkPublic := func(out string, v *VerifiedCheckpoint) {
		t.Helper()
		checkMode(out, 0o755)
		checkMode(filepath.Join(out, checkpointIndexName), 0o644)
		generation := filepath.Join(out, v.ManifestDigest)
		checkMode(generation, 0o755)
		checkMode(filepath.Join(generation, CheckpointState), 0o755)
		checkMode(filepath.Join(generation, ManifestName), 0o644)
		for _, f := range v.Manifest.Files {
			checkMode(filepath.Join(generation, f.Name), 0o644)
		}
	}
	out := filepath.Join(t.TempDir(), "catalog")
	v, err := PublishCheckpoint(t.Context(), in, opt, 2, out, 2, export)
	require.NoError(t, err)
	checkPublic(out, v)
	next, nextFiles, _ := checkpointFixture(t, 3)
	put(next, nextFiles)
	unix.Umask(0o077)
	latest, err := PublishCheckpoint(t.Context(), in, opt, 3, out, 2, export)
	require.NoError(t, err)
	require.Equal(t, uint64(3), latest.Manifest.ExecutionCheckpoint.Height)
	raw, err := os.ReadFile(filepath.Join(out, checkpointIndexName))
	require.NoError(t, err)
	index, err := decodeCheckpointIndex(raw)
	require.NoError(t, err)
	require.Equal(t, []string{latest.ManifestDigest, v.ManifestDigest}, index.Checkpoints)
	checkPublic(out, latest)
	checkPublic(out, v)

	fresh := filepath.Join(filepath.Dir(out), "fresh")
	newCatalog, err := PublishCheckpoint(t.Context(), in, opt, 3, fresh, 1, export)
	require.NoError(t, err)
	checkPublic(fresh, newCatalog)
	for _, catalog := range []string{out, fresh} {
		checkMode(filepath.Join(catalog, ".publish.lock"), 0o600)
		work := filepath.Join(catalog, publisherWork)
		checkMode(work, 0o700)
		checkMode(filepath.Join(work, publisherOwned), 0o600)
	}
	checkMode(filepath.Join(out, latest.ManifestDigest, publisherOwned), 0o600)
}

func TestCheckpointPublisherKeepsLastVerifiedGenerations(t *testing.T) {
	ctx := context.Background()
	first, files, opt := checkpointFixture(t, 2)
	opt.MaxBytes = 1 << 20
	archiveDir := filepath.Join(t.TempDir(), "archive")
	put := checkpointArchiveFixture(t, archiveDir)
	put(first, files)
	out := filepath.Join(t.TempDir(), "catalog")
	in := ExportInput{GenesisID: opt.Pins.GenesisID, UTBBundle: files[UTBFile], ArchiveDir: archiveDir, Now: time.Unix(1, 0),
		Ureth: func(height uint64, hash string) (*UrethRef, error) {
			return &UrethRef{HeadNumber: height, HeadHash: hash}, nil
		}}
	exports := 0
	export := func(_ context.Context, _ uint64, path string, _ *os.File) error {
		exports++
		require.NoError(t, os.Mkdir(path, 0o700))
		return os.WriteFile(filepath.Join(path, ManifestName), []byte("opaque"), 0o600)
	}
	_, err := PublishCheckpoint(ctx, in, opt, 2, out, 1, export)
	require.ErrorContains(t, err, "no valid record of block 1")
	require.Zero(t, exports, "publication must refuse an unmarked archive with a gap")
	parent, parentFiles, _ := checkpointFixture(t, 1)
	put(parent, parentFiles)
	v, err := PublishCheckpoint(ctx, in, opt, 2, out, 1, export)
	require.NoError(t, err)
	_, err = PublishCheckpoint(ctx, in, opt, 2, out, 1, export)
	require.NoError(t, err)
	require.Equal(t, 1, exports)
	next, nextFiles, _ := checkpointFixture(t, 3)
	put(next, nextFiles)
	held, err := PublishCheckpoint(ctx, in, opt, 2, out, 1, export)
	require.NoError(t, err)
	require.Equal(t, v.ManifestDigest, held.ManifestDigest, "the newer archive tip exceeds the requested height bound")
	require.Equal(t, 1, exports)
	latest, err := PublishCheckpoint(ctx, in, opt, 3, out, 1, export)
	require.NoError(t, err)
	require.NotEqual(t, v.ManifestDigest, latest.ManifestDigest)
	retired := filepath.Join(out, v.ManifestDigest)
	require.DirExists(t, retired, "in-flight downloads can still finish")
	require.FileExists(t, filepath.Join(retired, publisherRetired))
	// Simulate a kill after the index rewrite, before retirement was recorded.
	require.NoError(t, os.Remove(filepath.Join(retired, publisherRetired)))
	work := filepath.Join(out, publisherWork)
	// Also leave a marked publisher's stage and an interrupted recursive deletion.
	for _, name := range []string{publisherStage, publisherTrash} {
		require.NoError(t, os.Mkdir(filepath.Join(work, name), 0o700))
		require.NoError(t, os.WriteFile(filepath.Join(work, name, "leftover"), []byte("state"), 0o600))
	}
	// Model a kill after the generation rename, before the index rewrite.
	var orphanManifest Manifest
	require.NoError(t, json.Unmarshal(latest.ManifestRaw, &orphanManifest))
	orphanManifest.Created = "2000-01-01T00:00:00Z"
	orphanRaw, err := orphanManifest.Encode()
	require.NoError(t, err)
	orphan := filepath.Join(out, ManifestDigest(orphanRaw))
	require.NoError(t, os.Mkdir(orphan, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(orphan, ManifestName), orphanRaw, 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(orphan, publisherOwned), []byte(publisherOwned), 0o600))
	foreign := filepath.Join(out, "0x"+strings.Repeat("d", 64))
	require.NoError(t, os.Mkdir(foreign, 0o755))
	_, err = PublishCheckpoint(ctx, in, opt, 3, out, 1, export)
	require.NoError(t, err)
	require.Equal(t, 2, exports, "recovery runs even when no export is due")
	for _, path := range []string{retired, orphan} {
		mark := filepath.Join(path, publisherRetired)
		require.FileExists(t, mark)
		past := time.Now().Add(-checkpointReaderGrace - time.Minute)
		require.NoError(t, os.Chtimes(mark, past, past))
	}
	_, err = PublishCheckpoint(ctx, in, opt, 3, out, 1, export)
	require.NoError(t, err)
	for _, path := range []string{retired, orphan, filepath.Join(work, publisherStage), filepath.Join(work, publisherTrash)} {
		require.NoDirExists(t, path)
	}
	require.DirExists(t, foreign, "unmarked directories are outside publisher ownership")
	server := httptest.NewServer(http.FileServer(http.Dir(out)))
	t.Cleanup(server.Close)
	got, err := FetchCheckpoint(ctx, server.URL, filepath.Join(t.TempDir(), "seed"), opt)
	require.NoError(t, err)
	require.Equal(t, latest.ManifestDigest, got.ManifestDigest)
}
