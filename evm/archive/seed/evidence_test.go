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
	utb "github.com/unicitynetwork/bft-core/core/trustbase"
	"github.com/unicitynetwork/bft-core/internal/testutils/certifiedchain"
)

// The evidence for a start at the seed's block comes from the same archive record as the seed, and an export that fails leaves no evidence behind.
func TestExportWritesTheEvidenceOfItsBlock(t *testing.T) {
	chain := certifiedchain.New(t, 5, 0)
	header := gethtypes.Header{Number: big.NewInt(2), Root: common.Hash{7}, Difficulty: big.NewInt(0)}
	headerRaw, err := rlp.EncodeToBytes(&header)
	require.NoError(t, err)
	ir := chain.InputRecord(0)
	ir.RoundNumber, ir.Hash, ir.BlockHash = 2, header.Root.Bytes(), header.Hash().Bytes()
	tr := certifiedchain.Technical(2)
	uc := chain.Certify(chain.Signer, ir, tr, 6)
	uc.UnicitySeal.NetworkID, uc.UnicitySeal.Signatures = chain.TrustBase.NetworkID, nil
	require.NoError(t, uc.UnicitySeal.Sign(chain.TrustBase.RootNodes[0].NodeID, chain.Signer))
	ucRaw, err := types.Cbor.Marshal(uc)
	require.NoError(t, err)
	trRaw, err := types.Cbor.Marshal(tr)
	require.NoError(t, err)
	entry, err := utb.BuildUnsigned(nil, utb.FromProjection(chain.TrustBase))
	require.NoError(t, err)
	entryRaw, err := entry.MarshalCBOR()
	require.NoError(t, err)
	history, err := types.EncodeTrustBaseBundle([][]byte{entryRaw})
	require.NoError(t, err)
	pin, err := entry.EntryID()
	require.NoError(t, err)

	dir := t.TempDir()
	store, err := archive.Open(filepath.Join(dir, "archive"))
	require.NoError(t, err)
	rec := &archive.Record{Header: headerRaw, Body: []byte("b"), CanonicalRootInput: []byte("root input"), OriginalUC: []byte("uc"), OriginalTR: []byte("tr"),
		ResultingUC: ucRaw, ResultingTR: trRaw, Companion: []byte("c")}
	require.NoError(t, store.Put(archive.Request{Context: archive.Context{NetworkID: types.NetworkID(chain.TrustBase.NetworkID), PartitionID: uc.GetPartitionID(),
		RootEpoch: uc.GetRootEpoch(), ExecutionIdentity: []byte("fixture"), FullShardConfHash: [32]byte{1}, RegistryAddress: [20]byte{2}, RegistryCodeHash: [32]byte{3},
		GenesisCommitment: [32]byte{4}, EVMGenesisHash: [32]byte{5}}, BlockHash: header.Hash()}, rec))

	in := ExportInput{UTBBundle: history, GenesisID: pin, ArchiveDir: filepath.Join(dir, "archive"), Now: time.Unix(1, 0), BaseEvidence: filepath.Join(dir, "evidence.cbor")}
	out := filepath.Join(dir, "seed")
	require.NoError(t, os.Mkdir(out, 0o755))
	_, err = Export(in, out, false)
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
