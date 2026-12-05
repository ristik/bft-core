package seed

import (
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	gethtypes "github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-go-base/types"

	"github.com/unicitynetwork/bft-core/core/archive"
	"github.com/unicitynetwork/bft-core/core/archive/archivetest"
	utb "github.com/unicitynetwork/bft-core/core/trustbase"
	"github.com/unicitynetwork/bft-core/evm/archive"
	"github.com/unicitynetwork/bft-core/internal/testutils/certifiedchain"
)

type exportFixture struct {
	in      ExportInput
	dir     string
	header  []byte
	request archive.Request // of block 2, the certified one
	record  *archive.Record
	genesis common.Hash
	chain   *certifiedchain.Chain
}

// put stores a record of a header as an archive holds it.
func (f *exportFixture) put(t *testing.T, h *gethtypes.Header) {
	t.Helper()
	store, err := archive.OpenWithCoverage(f.in.ArchiveDir, evmarchive.Coverage())
	require.NoError(t, err)
	q, rec := f.request, *f.record
	q.BlockHash = h.Hash()
	rec.Header, err = rlp.EncodeToBytes(h)
	require.NoError(t, err)
	uc, tr := f.certifyHeader(t, h)
	rec.ResultingUC, err = types.Cbor.Marshal(uc)
	require.NoError(t, err)
	rec.ResultingTR = tr
	require.NoError(t, store.Put(q, &rec))
}

func (f *exportFixture) first() *gethtypes.Header {
	return &gethtypes.Header{Number: big.NewInt(1), ParentHash: f.genesis, Difficulty: big.NewInt(0)}
}

func (f *exportFixture) certifyHeader(t *testing.T, header *gethtypes.Header) (*types.UnicityCertificate, []byte) {
	t.Helper()
	chain := f.chain
	height := header.Number.Uint64()
	ir := chain.InputRecord(0)
	ir.RoundNumber, ir.Hash, ir.BlockHash = height, header.Root.Bytes(), header.Hash().Bytes()
	tr := certifiedchain.Technical(height)
	uc := chain.Certify(chain.Signer, ir, tr, height+4)
	uc.UnicitySeal.NetworkID, uc.UnicitySeal.Signatures = chain.TrustBase.NetworkID, nil
	require.NoError(t, uc.UnicitySeal.Sign(chain.TrustBase.RootNodes[0].NodeID, chain.Signer))
	trRaw, err := types.Cbor.Marshal(tr)
	require.NoError(t, err)
	return uc, trRaw
}

// newExportFixture is an exporter whose archive holds the certified block 2 alone.
func newExportFixture(t *testing.T) *exportFixture {
	t.Helper()
	f := &exportFixture{dir: t.TempDir(), genesis: common.Hash{1}}
	chain := certifiedchain.New(t, 5, 0)
	f.chain = chain
	header := gethtypes.Header{Number: big.NewInt(2), ParentHash: f.first().Hash(), Root: common.Hash{7}, Difficulty: big.NewInt(0)}
	headerRaw, err := rlp.EncodeToBytes(&header)
	require.NoError(t, err)
	uc, trRaw := f.certifyHeader(t, &header)
	ucRaw, err := types.Cbor.Marshal(uc)
	require.NoError(t, err)
	entry, err := utb.BuildUnsigned(nil, utb.FromProjection(chain.TrustBase))
	require.NoError(t, err)
	entryRaw, err := entry.MarshalCBOR()
	require.NoError(t, err)
	history, err := types.EncodeTrustBaseBundle([][]byte{entryRaw})
	require.NoError(t, err)
	pin, err := entry.EntryID()
	require.NoError(t, err)

	f.header = headerRaw
	f.in = ExportInput{UTBBundle: history, GenesisID: pin, ArchiveDir: filepath.Join(f.dir, "archive"), Now: time.Unix(1, 0)}
	store, err := archive.OpenWithCoverage(f.in.ArchiveDir, evmarchive.Coverage())
	require.NoError(t, err)
	f.record = &archive.Record{Header: headerRaw, Body: []byte("b"), CanonicalRootInput: []byte("root input"), OriginalUC: []byte("uc"), OriginalTR: []byte("tr"),
		ResultingUC: ucRaw, ResultingTR: trRaw, Companion: []byte("c")}
	f.request = archive.Request{Context: archive.Context{NetworkID: types.NetworkID(chain.TrustBase.NetworkID), PartitionID: uc.GetPartitionID(),
		RootEpoch: uc.GetRootEpoch(), ExecutionIdentity: []byte("fixture"), FullShardConfHash: [32]byte{1}, RegistryAddress: [20]byte{2}, RegistryCodeHash: [32]byte{3},
		GenesisCommitment: [32]byte{4}, EVMGenesisHash: f.genesis}, BlockHash: header.Hash()}
	require.NoError(t, store.Put(f.request, f.record))
	return f
}

// A missing mark is no full history: an archive without one exports only if its records reach from the certified tip down to block 1.
func TestExportNeedsEveryBlockOfAnUnmarkedArchive(t *testing.T) {
	f := newExportFixture(t)
	out := filepath.Join(f.dir, "seed")
	refused := func() {
		t.Helper()
		_, err := Export(f.in, out, false)
		require.ErrorIs(t, err, ErrSeed)
		require.ErrorContains(t, err, "history unknown: the archive holds no valid record of block 1")
		require.NoDirExists(t, out)
	}
	refused() // the archive of a base, from before the mark or copied without it

	f.put(t, &gethtypes.Header{Number: big.NewInt(1), ParentHash: common.Hash{2}, Difficulty: big.NewInt(0)})
	refused() // a block 1 of another chain is not this one's

	f.put(t, f.first())
	_, err := Export(f.in, out, false)
	require.NoError(t, err)

	store, err := archive.OpenWithCoverage(f.in.ArchiveDir, evmarchive.Coverage())
	require.NoError(t, err)
	require.NoError(t, store.MarkPartialHistory())
	_, err = Export(f.in, filepath.Join(f.dir, "another"), false)
	require.ErrorContains(t, err, "started from a certified base", "a marked archive exports nothing, whatever it holds")
}

func fullLegacyArchive(t *testing.T) (*exportFixture, ExportInput, string) {
	t.Helper()
	f := newExportFixture(t)
	first := f.first()
	f.put(t, first)
	store, err := archive.OpenWithCoverage(f.in.ArchiveDir, evmarchive.Coverage())
	require.NoError(t, err)
	q := f.request
	q.BlockHash = first.Hash()
	previous, err := store.Get(q)
	require.NoError(t, err)
	in := f.in
	in.ArchiveDir = t.TempDir()
	name, err := archivetest.WriteDirectoryLayout(in.ArchiveDir, q, previous, false)
	require.NoError(t, err)
	_, err = archivetest.WriteDirectoryLayout(in.ArchiveDir, f.request, f.record, false)
	require.NoError(t, err)
	return f, in, filepath.Join(in.ArchiveDir, name)
}

func TestExportRebuildsAFullLegacyArchive(t *testing.T) {
	f, in, first := fullLegacyArchive(t)
	_, err := evmarchive.Coverage().Read(in.ArchiveDir)
	require.ErrorIs(t, err, archive.ErrHistoryUnknown)
	_, err = Export(in, filepath.Join(f.dir, "legacy-seed"), false)
	require.NoError(t, err)
	view, err := evmarchive.Coverage().Read(in.ArchiveDir)
	require.NoError(t, err)
	require.Equal(t, f.request, view.Request)
	require.Zero(t, view.Missing)

	chunks, err := filepath.Glob(filepath.Join(first, "*.chunk"))
	require.NoError(t, err)
	require.NotEmpty(t, chunks)
	require.NoError(t, os.Remove(chunks[0]))
	_, err = evmarchive.Coverage().Read(in.ArchiveDir)
	require.ErrorIs(t, err, archive.ErrHistoryUnknown, "a legacy record directory participates in the stamp")
	out := filepath.Join(f.dir, "after-chunk-loss")
	_, err = Export(in, out, false)
	require.ErrorContains(t, err, "no valid record of block 1")
	require.NoDirExists(t, out)
}

func TestExportFromAReadOnlyLegacyArchive(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("requires an unprivileged user to verify read-only archive access")
	}
	f, in, _ := fullLegacyArchive(t)
	require.NoError(t, os.Chmod(in.ArchiveDir, 0500))
	t.Cleanup(func() { require.NoError(t, os.Chmod(in.ArchiveDir, 0700)) })
	out := filepath.Join(f.dir, "read-only-seed")
	_, err := Export(in, out, false)
	require.NoError(t, err)
	require.DirExists(t, out)
	require.NoDirExists(t, filepath.Join(in.ArchiveDir, ".coverage"))
}

// The evidence for a start at the seed's block comes from the same archive record as the seed, and an export that fails leaves no evidence behind.
func TestExportWritesTheEvidenceOfItsBlock(t *testing.T) {
	f := newExportFixture(t)
	f.put(t, f.first())
	in, dir, headerRaw := f.in, f.dir, f.header
	in.BaseEvidence = filepath.Join(dir, "evidence.cbor")
	out := filepath.Join(dir, "seed")
	require.NoError(t, os.Mkdir(out, 0o755))
	_, err := Export(in, out, false)
	require.Error(t, err, "the seed directory exists")
	require.NoFileExists(t, in.BaseEvidence)

	require.NoError(t, os.Remove(out))
	_, err = Export(in, out, false)
	require.NoError(t, err)
	raw, err := os.ReadFile(in.BaseEvidence)
	require.NoError(t, err)
	evidence, err := archive.DecodeBaseEvidence(raw)
	require.NoError(t, err)
	require.Equal(t, archive.BaseEvidence{Header: headerRaw, RootInput: []byte("root input"), UC: []byte("uc"), TR: []byte("tr")}, evidence)

	in.BaseEvidence = filepath.Join(dir, "evidence.cbor")
	_, err = Export(in, filepath.Join(dir, "another"), false)
	require.ErrorIs(t, err, os.ErrExist, "an existing file is never replaced")
	require.NoDirExists(t, filepath.Join(dir, "another"))

	for _, bad := range [][]byte{nil, raw[:len(raw)-1], append(raw[:len(raw):len(raw)], 0), make([]byte, archive.MaxBaseEvidenceBytes+1)} {
		_, err := archive.DecodeBaseEvidence(bad)
		require.ErrorIs(t, err, archive.ErrBaseEvidence)
	}
}
