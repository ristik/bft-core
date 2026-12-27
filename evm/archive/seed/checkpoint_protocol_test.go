package seed

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-go-base/types"

	"github.com/unicitynetwork/bft-core/core/archive"
	q3format "github.com/unicitynetwork/bft-core/core/epoch/format"
	activationproof "github.com/unicitynetwork/bft-core/core/epoch/proof"
	q3active "github.com/unicitynetwork/bft-core/core/epoch/runtime"
	utb "github.com/unicitynetwork/bft-core/core/trustbase"
	testcertificates "github.com/unicitynetwork/bft-core/internal/testutils/certificates"
	"github.com/unicitynetwork/bft-core/internal/testutils/certifiedchain"
	"github.com/unicitynetwork/bft-core/internal/testutils/q3fixture"
)

// activatedChain is a UTB deployment one activation in: its genesis, the signed trust-base history through epoch 2 and the activation bundle of
// epoch 2. newRevisionFourChain is one of protocol revision 4 (q3format.Q3ConfigDerived), newLegacyChain one of the final-handoff rule
// (q3format.Q3ConfigUTBFinal), the tuple of a deployment that pins none.
type activatedChain struct {
	f          *q3fixture.Fixture
	utbRaw     []byte
	bundle     *types.TrustBaseBundle
	genesisID  [types.TrustBaseV2IDLen]byte
	tipID      [types.TrustBaseV2IDLen]byte
	activation []byte
}

func newRevisionFourChain(t *testing.T) *activatedChain {
	t.Helper()
	c := newActivatedChain(t, q3fixture.Options{Derived: true})
	require.True(t, c.f.Protocol().Derived())
	return c
}

func newLegacyChain(t *testing.T) *activatedChain {
	t.Helper()
	c := newActivatedChain(t, q3fixture.Options{UTBFinal: true})
	require.Equal(t, c.tuple(t, q3format.Q3ConfigUTBFinal), c.f.Protocol())
	return c
}

func newActivatedChain(t *testing.T, o q3fixture.Options) *activatedChain {
	t.Helper()
	f := q3fixture.New(t, o)
	genesis, err := utb.BuildUnsigned(nil, utb.FromProjection(f.Old))
	require.NoError(t, err)
	genesisRaw, err := genesis.MarshalCBOR()
	require.NoError(t, err)
	entries := [][]byte{genesisRaw}
	for parent := o.After; parent != nil; parent = parent.Prev {
		old := parent.Proof.Endorsement.UTB
		previous, err := utb.Signed(old.Unsigned, old.Signatures)
		require.NoError(t, err)
		entries = append(entries[:1], append([][]byte{previous}, entries[1:]...)...)
	}
	endorsed := f.Proof.CommitQC.UTB
	if f.Proof.Endorsement != nil {
		endorsed = f.Proof.Endorsement.UTB
	}
	successorRaw, err := utb.Signed(endorsed.Unsigned, endorsed.Signatures)
	require.NoError(t, err)
	utbRaw, err := types.EncodeTrustBaseBundle(append(entries, successorRaw))
	require.NoError(t, err)
	bundle, err := types.DecodeTrustBaseBundle(utbRaw, types.TrustBaseLimits{MaxBytes: len(utbRaw), MaxEntries: 8})
	require.NoError(t, err)
	env := f.Envelope
	env.Links = []q3format.Link{f.Link}
	raw, err := env.Encode()
	require.NoError(t, err)
	activation, err := q3active.EncodeBundle(q3active.Bundle{Envelope: raw, Snapshot: f.Snapshot, Candidate: f.Candidate})
	require.NoError(t, err)
	c := &activatedChain{f: f, utbRaw: utbRaw, bundle: bundle, activation: activation}
	c.genesisID, err = genesis.EntryID()
	require.NoError(t, err)
	c.tipID, err = bundle.Tip().EntryID()
	require.NoError(t, err)
	return c
}

// checkpoint is the EVM shard's block `height`, certified by the successor committee.
func (c *activatedChain) checkpoint(t *testing.T, height uint64) (*Manifest, map[string][]byte) {
	t.Helper()
	header := checkpointHeader(height)
	raw, err := rlp.EncodeToBytes(header)
	require.NoError(t, err)
	conf := c.f.ShardConf
	ir := &types.InputRecord{Version: 1, RoundNumber: height, Epoch: conf.Epoch, PreviousHash: bytes.Repeat([]byte{3}, 32), Hash: header.Root.Bytes(),
		BlockHash: header.Hash().Bytes(), SummaryValue: []byte{}, Timestamp: testcertificates.SealTimestamp}
	tr := certifiedchain.Technical(height)
	tr.Epoch = conf.Epoch
	trHash, err := tr.Hash()
	require.NoError(t, err)
	uc := testcertificates.CreateUnicityCertificate(t, c.f.NewNodes[0].Signer, ir, conf, 20+height, bytes.Repeat([]byte{0xb0}, 32), trHash)
	uc.UnicitySeal.Epoch, uc.UnicitySeal.NetworkID, uc.UnicitySeal.Signatures = c.bundle.Tip().Epoch, conf.NetworkID, nil
	for _, n := range c.f.NewNodes {
		require.NoError(t, uc.UnicitySeal.Sign(n.PeerConf.ID.String(), n.Signer))
	}
	ucRaw, err := types.Cbor.Marshal(uc)
	require.NoError(t, err)
	trRaw, err := types.Cbor.Marshal(tr)
	require.NoError(t, err)
	evidence, err := (archive.BaseEvidence{Header: raw, RootInput: []byte("root input"), UC: ucRaw, TR: trRaw}).Encode()
	require.NoError(t, err)
	m, files := assemble(c.bundle, c.tipID, c.utbRaw, ucRaw, trRaw, uc, c.genesisID, time.Unix(1, 0))
	m.Format = CheckpointFormat
	m.ExecutionCheckpoint = &ExecutionCheckpoint{Height: height}
	for _, f := range []struct {
		name string
		data []byte
	}{
		{CheckpointEvidence, evidence}, {activationName(c.bundle.Tip().Epoch), c.activation},
		{"state/manifest.json", []byte("opaque execution manifest")}, {"state/state-00000000.bin", []byte("opaque state")},
	} {
		m.Files = append(m.Files, File{Name: f.name, Size: int64(len(f.data)), SHA256: sum(f.data)})
		files[f.name] = f.data
	}
	return m, files
}

func (c *activatedChain) options() CheckpointOptions {
	return CheckpointOptions{Pins: Pins{GenesisID: c.genesisID, ShardConf: c.f.ShardConf}, Genesis: c.f.Old, MaxBytes: 1 << 20}
}

func (c *activatedChain) tuple(t *testing.T, tuple func(uint64, [32]byte) q3format.ProtocolConfig) q3format.ProtocolConfig {
	t.Helper()
	cfg, err := q3format.ConfigOf(c.f.Old, tuple)
	require.NoError(t, err)
	return cfg
}

// A checkpoint of a revision-4 deployment verifies under the deployment's pin only. The evidence never selects the rule it is verified under: without
// a pin the default (the final-handoff rule, as a root without a pin) is selected and the revision-4 history refused, and a pin of another tuple
// is refused, never replaced (#1511 final review B4).
func TestARevisionFourCheckpointIsVerifiedUnderTheDeploymentsPinOnly(t *testing.T) {
	c := newRevisionFourChain(t)
	m, files := c.checkpoint(t, 3)
	raw, err := m.Encode()
	require.NoError(t, err)
	derived := c.f.Protocol()
	_, pin, err := verifyCheckpointEvidence(raw, m, files, CheckpointOptions{Pins: c.options().Pins, Genesis: c.f.Old, Protocol: derived})
	require.NoError(t, err)
	require.Equal(t, derived, pin.Protocol)
	require.EqualValues(t, 2, pin.RootEpoch)
	require.Equal(t, c.f.History.Tip().BodyID(), pin.BodyID)
	_, _, err = verifyCheckpointEvidence(raw, m, files, CheckpointOptions{Pins: c.options().Pins, Genesis: c.f.Old, Protocol: q3format.ProtocolConfig{}})
	require.ErrorContains(t, err, "pin the deployment's tuple", "no pin selects the default")
	for name, tuple := range map[string]func(uint64, [32]byte) q3format.ProtocolConfig{
		"the final rule of revision 3": q3format.Q3ConfigUTBFinal,
	} {
		_, _, err := verifyCheckpointEvidence(raw, m, files, CheckpointOptions{Pins: c.options().Pins, Genesis: c.f.Old, Protocol: c.tuple(t, tuple)})
		require.ErrorContains(t, err, "the deployment pins", name)
	}
	// an epoch-1 checkpoint has no history to name a tuple, and verifies as before
	m1, files1, opt1 := checkpointFixture(t, 3)
	raw1, err := m1.Encode()
	require.NoError(t, err)
	_, pin, err = verifyCheckpointEvidence(raw1, m1, files1, opt1)
	require.NoError(t, err)
	require.True(t, pin.Protocol.UTB())
}

// The tuple is selected before the evidence is read: the pin, or else the default a root without a pin takes. The history's tuple is compared with
// it and never adopted.
func TestHistoryProtocolSelectsTheTupleIndependentlyOfTheEvidence(t *testing.T) {
	legacy := newLegacyChain(t)
	got, err := HistoryProtocol(legacy.f.Old, q3format.ProtocolConfig{}, [][]byte{legacy.activation})
	require.NoError(t, err, "the default is the final-handoff rule")
	require.Equal(t, legacy.tuple(t, q3format.Q3ConfigUTBFinal), got)
	got, err = HistoryProtocol(legacy.f.Old, q3format.ProtocolConfig{}, nil)
	require.NoError(t, err)
	require.Equal(t, legacy.tuple(t, q3format.Q3ConfigUTBFinal), got, "no history: the default stands")

	c := newRevisionFourChain(t)
	_, err = HistoryProtocol(c.f.Old, q3format.ProtocolConfig{}, [][]byte{c.activation})
	require.ErrorContains(t, err, "pin the deployment's tuple")
	got, err = HistoryProtocol(c.f.Old, c.f.Protocol(), [][]byte{c.activation})
	require.NoError(t, err)
	require.Equal(t, c.f.Protocol(), got)
	env := c.f.Envelope
	env.Links = append([]q3format.Link(nil), env.Links...)
	env.Links[len(env.Links)-1].Body.Config = c.tuple(t, q3format.Q3Config)
	envRaw, err := env.Encode()
	require.NoError(t, err)
	changed, err := q3active.EncodeBundle(q3active.Bundle{Envelope: envRaw, Snapshot: c.f.Snapshot})
	require.NoError(t, err)
	_, err = HistoryProtocol(c.f.Old, c.f.Protocol(), [][]byte{changed})
	require.ErrorContains(t, err, "the deployment pins")
}

func TestCheckpointUsesSharedArchiveAndVerifiesOlderActivations(t *testing.T) {
	first := newActivatedChain(t, q3fixture.Options{Checkpoint: true})
	c := newActivatedChain(t, q3fixture.Options{Checkpoint: true, After: first.f})
	require.True(t, c.f.Protocol().Checkpoint())
	opt := NewPublisher(c.options())
	opt.Protocol = c.f.Protocol()
	ctx := t.Context()
	in, export, _ := c.replica(t)
	catalog := filepath.Join(t.TempDir(), "catalog")
	in.ActivationDir = t.TempDir()
	current := filepath.Join(in.ActivationDir, activationName(3))
	previous := filepath.Join(in.ActivationDir, activationName(2))
	require.NoError(t, os.WriteFile(current, c.activation, 0o600))
	_, err := PublishCheckpoint(ctx, in, opt, 2, catalog, 1, export)
	require.Error(t, err)
	require.NoFileExists(t, filepath.Join(catalog, "index.json"))
	require.NoError(t, os.WriteFile(previous, first.activation, 0o600))
	published, err := PublishCheckpoint(ctx, in, opt, 2, catalog, 1, export)
	require.NoError(t, err)
	require.EqualValues(t, 3, published.Pin.RootEpoch)
	require.Empty(t, published.Manifest.Archive.BundleEpochs)
	require.NotContains(t, published.Files, activationName(2))
	require.Contains(t, published.Files, activationName(3))
	path := filepath.Join(catalog, activationArchive, activationName(2))
	require.FileExists(t, path)
	require.NoFileExists(t, filepath.Join(catalog, published.ManifestDigest, activationName(2)))
	server := httptest.NewServer(http.FileServer(http.Dir(catalog)))
	t.Cleanup(server.Close)
	dir := filepath.Join(t.TempDir(), published.ManifestDigest)
	cache := filepath.Join(dir+".activations", activationName(2))
	require.NoError(t, os.Mkdir(filepath.Dir(cache), 0o700))
	require.NoError(t, os.WriteFile(cache, c.activation, 0o600))
	fetched, err := FetchCheckpoint(ctx, server.URL, dir, c.optionsWithProtocol())
	require.NoError(t, err)
	require.Equal(t, published.Pin, fetched.Pin)
	old, err := fetched.Activation(2)
	require.NoError(t, err)
	require.Equal(t, first.activation, old)
	_, err = ReadCheckpointPin(dir+"/", c.optionsWithProtocol())
	require.NoError(t, err)
	t.Chdir(dir)
	_, err = ReadCheckpointPin(".", c.optionsWithProtocol())
	require.NoError(t, err)
	_, err = ReadCheckpointPin(filepath.Join(catalog, published.ManifestDigest)+"/", c.optionsWithProtocol())
	require.NoError(t, err)
	require.NoError(t, os.Remove(cache))
	_, err = ReadCheckpointPin(dir, c.optionsWithProtocol())
	require.Error(t, err)
	_, err = FetchCheckpoint(ctx, server.URL, dir, c.optionsWithProtocol())
	require.NoError(t, err)
	for _, bad := range [][]byte{nil, make([]byte, MaxActivationBytes+1), c.activation} {
		require.NoError(t, os.WriteFile(cache, bad, 0o600))
		_, err = FetchCheckpoint(ctx, server.URL, dir, c.optionsWithProtocol())
		require.NoError(t, err)
		got, err := os.ReadFile(cache)
		require.NoError(t, err)
		require.Equal(t, first.activation, got)
	}
	require.NoError(t, os.Remove(cache))
	require.NoError(t, os.Symlink(current, cache))
	_, err = FetchCheckpoint(ctx, server.URL, dir, c.optionsWithProtocol())
	require.NoError(t, err)
	info, err := os.Lstat(cache)
	require.NoError(t, err)
	require.True(t, info.Mode().IsRegular())
	require.NoError(t, os.WriteFile(cache, c.activation, 0o600))
	replacement := c.optionsWithProtocol()
	replacement.NewCheckpoint = true
	_, err = FetchCheckpoint(ctx, server.URL, dir, replacement)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, c.activation, 0o644))
	_, err = FetchCheckpoint(ctx, server.URL, dir+"-bad", c.optionsWithProtocol())
	require.ErrorContains(t, err, server.URL+"/activations")
	require.NoFileExists(t, filepath.Join(dir+"-bad.activations", activationName(2)))
	require.NoDirExists(t, dir+"-bad")
}

func TestPublisherOpensOlderCheckpointBeforeCachingIt(t *testing.T) {
	first := newActivatedChain(t, q3fixture.Options{Checkpoint: true, Commitment: bytes.Repeat([]byte{0x5a}, 32)})
	c := newActivatedChain(t, q3fixture.Options{Checkpoint: true, After: first.f})
	in, export, _ := c.replica(t)
	catalog := t.TempDir()
	_, err := PublishCheckpoint(t.Context(), in, NewPublisher(c.optionsWithProtocol()), 2, catalog, 1, export)
	require.ErrorContains(t, err, "activation bundle 2")
	require.NoFileExists(t, filepath.Join(catalog, activationArchive, activationName(2)))
	require.NoFileExists(t, filepath.Join(catalog, checkpointIndexName))
}

func TestPublisherResumesOnlyMatchingHistoryAndRepairsArchive(t *testing.T) {
	first := newActivatedChain(t, q3fixture.Options{Checkpoint: true})
	second := newActivatedChain(t, q3fixture.Options{Checkpoint: true, After: first.f})
	third := newActivatedChain(t, q3fixture.Options{Checkpoint: true, After: second.f})
	opt := NewPublisher(second.optionsWithProtocol())
	catalog := t.TempDir()
	in, export, _ := second.replica(t)
	previous, err := PublishCheckpoint(t.Context(), in, opt, 2, catalog, 2, export)
	require.NoError(t, err)
	require.EqualValues(t, 2, opt.prefix.lineage.Tip())
	genesis, err := activationproof.NewPinnedLineage(opt.Genesis, opt.Protocol)
	require.NoError(t, err)
	resumed, _ := opt.prefix.resume(previous.Verified, genesis, nil)
	require.Same(t, opt.prefix.lineage, resumed)
	// A repeated verification must actually skip the already opened record.
	repeat := opt
	repeat.history = func(epoch uint64) ([]byte, error) {
		t.Fatalf("replayed activation %d despite the verified prefix", epoch)
		return nil, nil
	}
	_, err = ReadCheckpointPin(filepath.Join(catalog, previous.ManifestDigest), repeat)
	require.NoError(t, err)
	other := newActivatedChain(t, q3fixture.Options{Checkpoint: true, Chain: first.f, Commitment: bytes.Repeat([]byte{0x5a}, 32)})
	foreign := *previous.Verified
	foreign.Bundle = other.bundle
	resumed, _ = opt.prefix.resume(&foreign, genesis, nil)
	require.Same(t, genesis, resumed)

	in, export, _ = third.replicaAt(t, 3)
	in.FetchActivation = func(_ context.Context, epoch uint64) ([]byte, error) {
		require.EqualValues(t, 4, epoch)
		return third.activation, nil
	}
	next, err := PublishCheckpoint(t.Context(), in, opt, 3, catalog, 2, export)
	require.NoError(t, err)
	require.EqualValues(t, 4, next.Pin.RootEpoch)
	require.EqualValues(t, 3, opt.prefix.lineage.Tip())
	require.NotEqual(t, previous.ManifestDigest, next.ManifestDigest)
	dir := filepath.Join(catalog, activationArchive)
	require.NoError(t, os.Remove(filepath.Join(dir, activationName(2))))
	in.FetchActivation = func(_ context.Context, epoch uint64) ([]byte, error) {
		require.EqualValues(t, 2, epoch)
		return first.activation, nil
	}
	_, err = PublishCheckpoint(t.Context(), in, opt, 3, catalog, 2, export)
	require.NoError(t, err)
	require.FileExists(t, filepath.Join(dir, activationName(2)))
	require.NoError(t, os.WriteFile(filepath.Join(dir, activationName(2)), []byte("damaged"), 0o644))
	_, err = PublishCheckpoint(t.Context(), in, opt, 3, catalog, 2, export)
	require.NoError(t, err)
	repaired, err := os.ReadFile(filepath.Join(dir, activationName(2)))
	require.NoError(t, err)
	require.Equal(t, first.activation, repaired)
	require.NoError(t, os.WriteFile(filepath.Join(dir, activationName(3)), first.activation, 0o644))
	in.FetchActivation = func(_ context.Context, epoch uint64) ([]byte, error) {
		require.EqualValues(t, 3, epoch)
		return second.activation, nil
	}
	_, err = PublishCheckpoint(t.Context(), in, NewPublisher(third.optionsWithProtocol()), 3, catalog, 2, export)
	require.NoError(t, err)
	_, err = ReadCheckpointPin(filepath.Join(catalog, next.ManifestDigest), third.optionsWithProtocol())
	require.NoError(t, err)
}

func TestPublisherRetriesMissingActivationAndReusesVerifiedArchive(t *testing.T) {
	first := newRevisionFourChain(t)
	c := newActivatedChain(t, q3fixture.Options{After: first.f})
	opt := NewPublisher(c.optionsWithProtocol())
	in, export, exports := c.replica(t)
	catalog := t.TempDir()
	index := filepath.Join(catalog, checkpointIndexName)
	initial, initialExport, _ := first.replica(t)
	_, err := PublishCheckpoint(t.Context(), initial, opt, 2, catalog, 1, initialExport)
	require.NoError(t, err)
	last, err := os.ReadFile(index)
	require.NoError(t, err)
	var requests []uint64
	in.FetchActivation = func(_ context.Context, epoch uint64) ([]byte, error) {
		requests = append(requests, epoch)
		return nil, os.ErrNotExist
	}
	_, err = PublishCheckpoint(t.Context(), in, opt, 2, catalog, 1, export)
	require.ErrorIs(t, err, os.ErrNotExist)
	require.Equal(t, []uint64{3}, requests)
	require.Zero(t, *exports)
	for _, epoch := range requests {
		require.NoFileExists(t, filepath.Join(catalog, activationArchive, activationName(epoch)))
	}
	got, err := os.ReadFile(index)
	require.NoError(t, err)
	require.Equal(t, last, got)
	in.FetchActivation = func(_ context.Context, epoch uint64) ([]byte, error) {
		require.EqualValues(t, 3, epoch)
		return first.activation, nil
	}
	_, err = PublishCheckpoint(t.Context(), in, opt, 2, catalog, 1, export)
	require.Error(t, err)
	require.NoFileExists(t, filepath.Join(catalog, activationArchive, activationName(3)))
	in.FetchActivation = func(_ context.Context, epoch uint64) ([]byte, error) {
		require.EqualValues(t, 3, epoch)
		return c.activation, nil
	}
	_, err = PublishCheckpoint(t.Context(), in, opt, 2, catalog, 1, export)
	require.NoError(t, err)
	in.FetchActivation = func(_ context.Context, epoch uint64) ([]byte, error) {
		t.Fatalf("unexpected fetch for archived epoch %d", epoch)
		return nil, nil
	}
	_, err = PublishCheckpoint(t.Context(), in, opt, 2, catalog, 1, export)
	require.NoError(t, err)
	require.Zero(t, *exports, "both fixtures have the same execution height")
}

func (c *activatedChain) optionsWithProtocol() CheckpointOptions {
	opt := c.options()
	opt.Protocol = c.f.Protocol()
	return opt
}

// The checkpoint path of a deployment after its first activation: `seed publish` from a replica's archive, `seed fetch --checkpoint` from the
// published catalog and `seed restore-pin --checkpoint` of the fetched directory. Each step verifies with the deployment's own pin and refuses the
// pin of another tuple before it writes anything. Without a pin, the final-handoff rule (the default) verifies and revision 4 is refused.
func TestACheckpointAfterTheFirstActivationIsPublishedFetchedAndRestored(t *testing.T) {
	for name, c := range map[string]*activatedChain{"revision 4": newRevisionFourChain(t), "final-handoff rule": newLegacyChain(t)} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			derived := c.f.Protocol().Derived()
			wrong := c.tuple(t, q3format.Q3ConfigUTBFinal)
			if !derived {
				wrong = c.tuple(t, q3format.Q3ConfigDerived)
			}
			opt := c.options()
			opt.MaxBytes = 1 << 20
			pinned := opt
			pinned.Protocol = c.f.Protocol()
			misPinned := opt
			misPinned.Protocol = wrong

			// publish
			in, export, exports := c.replica(t)
			out := filepath.Join(t.TempDir(), "catalog")
			_, err := PublishCheckpoint(ctx, in, misPinned, 2, out, 1, export)
			require.ErrorContains(t, err, "the deployment pins")
			require.Zero(t, *exports, "a refused pin exports nothing")
			_, err = PublishCheckpoint(ctx, in, opt, 2, out, 1, export)
			if derived {
				require.ErrorContains(t, err, "pin the deployment's tuple", "without a pin revision 4 is refused")
			} else {
				require.NoError(t, err)
			}
			published, err := PublishCheckpoint(ctx, in, pinned, 2, out, 1, export)
			require.NoError(t, err)
			require.Equal(t, c.f.Protocol(), published.Pin.Protocol)
			require.EqualValues(t, 2, published.Manifest.Checkpoint.RootEpoch)

			// fetch
			server := httptest.NewServer(http.FileServer(http.Dir(out)))
			t.Cleanup(server.Close)
			_, err = FetchCheckpoint(ctx, server.URL, filepath.Join(t.TempDir(), "seed"), misPinned)
			require.ErrorContains(t, err, "the deployment pins")
			dir := filepath.Join(t.TempDir(), "seed")
			fetched, err := FetchCheckpoint(ctx, server.URL, dir, pinned)
			require.NoError(t, err)
			require.Equal(t, published.ManifestDigest, fetched.ManifestDigest)
			_, err = FetchCheckpoint(ctx, server.URL, filepath.Join(t.TempDir(), "seed"), opt)
			if derived {
				require.ErrorContains(t, err, "pin the deployment's tuple")
			} else {
				require.NoError(t, err)
			}

			// restore
			_, err = ReadCheckpointPin(dir, misPinned)
			require.ErrorContains(t, err, "the deployment pins")
			restoring := []CheckpointOptions{pinned}
			if derived {
				_, err = ReadCheckpointPin(dir, opt)
				require.ErrorContains(t, err, "pin the deployment's tuple")
			} else {
				restoring = append(restoring, opt)
			}
			for _, o := range restoring {
				restored, err := ReadCheckpointPin(dir, o)
				require.NoError(t, err)
				require.Equal(t, c.f.Protocol(), restored.Pin.Protocol)
				require.EqualValues(t, 2, restored.Pin.RootEpoch)
				require.Equal(t, c.f.History.Tip().BodyID(), restored.Pin.BodyID)
				require.Equal(t, published.Pin.UC, restored.Pin.UC)
			}
		})
	}
}

// replica is the archive of a following replica that holds blocks 1 and 2, certified in epoch 2, and the activation bundle of epoch 2, with the
// export input and an export that counts its calls.
func (c *activatedChain) replica(t *testing.T) (ExportInput, func(context.Context, uint64, string, *os.File) error, *int) {
	t.Helper()
	return c.replicaAt(t, 2)
}

func (c *activatedChain) replicaAt(t *testing.T, tip uint64) (ExportInput, func(context.Context, uint64, string, *os.File) error, *int) {
	t.Helper()
	archiveDir := filepath.Join(t.TempDir(), "archive")
	store, err := archive.Open(archiveDir)
	require.NoError(t, err)
	var context0 archive.Context
	for height := uint64(1); height <= tip; height++ {
		m, files := c.checkpoint(t, height)
		q := archive.Request{Context: archive.Context{
			NetworkID: types.NetworkID(m.Network.NetworkID), PartitionID: types.PartitionID(m.Checkpoint.PartitionID),
			RootEpoch: m.Checkpoint.RootEpoch, ExecutionIdentity: []byte("fixture"),
			FullShardConfHash: [32]byte{1}, RegistryAddress: [20]byte{2}, RegistryCodeHash: [32]byte{3},
			GenesisCommitment: [32]byte{4}, EVMGenesisHash: [32]byte{5},
		}, BlockHash: common.HexToHash(m.Checkpoint.BlockHash)}
		evidence, err := archive.DecodeBaseEvidence(files[CheckpointEvidence])
		require.NoError(t, err)
		require.NoError(t, store.Put(q, &archive.Record{Header: evidence.Header, Body: []byte("b"), CanonicalRootInput: evidence.RootInput,
			OriginalUC: evidence.UC, OriginalTR: evidence.TR, ResultingUC: files[TipUCFile], ResultingTR: files[TipTRFile], Companion: []byte("c")}))
		context0 = q.Context
	}
	if c.f.Prev != nil {
		prev := c.f.Prev
		raw, err := q3active.EncodeBundle(q3active.Bundle{Envelope: prev.EnvelopeBytes, Snapshot: prev.Snapshot, Candidate: prev.Candidate})
		require.NoError(t, err)
		_, err = store.PutBundle(archive.BundleRequest{Context: context0, Epoch: c.bundle.Tip().Epoch - 1}, raw, nil)
		require.NoError(t, err)
	}
	_, err = store.PutBundle(archive.BundleRequest{Context: context0, Epoch: c.bundle.Tip().Epoch}, c.activation, nil)
	require.NoError(t, err)
	in := ExportInput{GenesisID: c.genesisID, UTBBundle: c.utbRaw, ArchiveDir: archiveDir, Now: time.Unix(1, 0),
		Ureth: func(height uint64, hash string) (*UrethRef, error) {
			return &UrethRef{HeadNumber: height, HeadHash: hash}, nil
		}}
	exports := new(int)
	export := func(_ context.Context, _ uint64, path string, _ *os.File) error {
		*exports++
		require.NoError(t, os.Mkdir(path, 0o700))
		return os.WriteFile(filepath.Join(path, ManifestName), []byte("opaque"), 0o600)
	}
	return in, export, exports
}
