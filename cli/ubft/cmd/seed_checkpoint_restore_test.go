package cmd

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	gethtypes "github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-go-base/types"
	"github.com/unicitynetwork/bft-go-base/util"

	"github.com/unicitynetwork/bft-core/core/archive"
	"github.com/unicitynetwork/bft-core/core/epoch/format"
	utb "github.com/unicitynetwork/bft-core/core/trustbase"
	"github.com/unicitynetwork/bft-core/evm/archive/seed"
	"github.com/unicitynetwork/bft-core/evm/archive/wiring"
	"github.com/unicitynetwork/bft-core/internal/testutils/certifiedchain"
)

func TestLoadBaseActivationsBindsTheCheckpointToTheRestorePin(t *testing.T) {
	dir := t.TempDir()
	_, genesisID := writeLocalCheckpoint(t, dir)
	genesis, err := util.ReadJsonFile(filepath.Join(dir, "trust-base.json"), &types.RootTrustBaseV1{})
	require.NoError(t, err)
	conf, err := util.ReadJsonFile(filepath.Join(dir, "full-shard-conf.json"), &types.PartitionDescriptionRecord{})
	require.NoError(t, err)
	uc, tr, err := loadRestorePin(filepath.Join(dir, seed.TipUCFile), filepath.Join(dir, seed.TipTRFile))
	require.NoError(t, err)
	opt := seed.CheckpointOptions{Pins: seed.Pins{GenesisID: genesisID, ShardConf: conf}, Genesis: genesis}
	verified, err := seed.ReadCheckpointPin(dir, opt)
	require.NoError(t, err)
	loaded, err := loadBaseActivations(dir, opt, uc, tr, hex0x(verified.Pin.BodyID[:]))
	require.NoError(t, err)
	require.Empty(t, loaded.bundles)
	tr.Round++
	_, err = loadBaseActivations(dir, opt, uc, tr, hex0x(verified.Pin.BodyID[:]))
	require.ErrorIs(t, err, archivewiring.ErrPin)
}

func TestSeedRestorePinChecksLocalCheckpointConfirmationBeforeStaging(t *testing.T) {
	dir := t.TempDir()
	entry, id := writeLocalCheckpoint(t, dir)
	genesis, err := util.ReadJsonFile(filepath.Join(dir, "trust-base.json"), &types.RootTrustBaseV1{})
	require.NoError(t, err)
	protocol, err := q3format.ConfigOf(genesis, q3format.Q3ConfigUTBFinal)
	require.NoError(t, err)
	stage := func(prefix string, extra ...string) (stdout, stderr string, err error) {
		cmd := seedRestorePinCmd()
		var out, warnings bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&warnings)
		cmd.SilenceUsage = true
		cmd.SetArgs(append([]string{"--checkpoint", "--utb-protocol-config-id", fmt.Sprintf("0x%x", protocol.Identity()), "--dir", dir, "--trust-base", filepath.Join(dir, "trust-base.json"),
			"--full-shard-conf", filepath.Join(dir, "full-shard-conf.json"), "--utb-genesis-id", hex0x(id[:]), "--out", prefix}, extra...))
		err = cmd.Execute()
		return out.String(), warnings.String(), err
	}
	const warning = "checkpoint pin has no recent independent confirmation"

	prefix := filepath.Join(dir, "advisory")
	out, warnings, err := stage(prefix)
	require.NoError(t, err)
	require.Contains(t, warnings, warning)
	require.Contains(t, warnings, "--expect-id "+hex0x(id[:]))
	require.Contains(t, out, "bodyID=")
	require.NotContains(t, out, warning, "stdout remains usable by restore scripts")
	require.FileExists(t, prefix+".uc.cbor")
	require.FileExists(t, prefix+".tr.cbor")

	prefix = filepath.Join(dir, "strict")
	_, _, err = stage(prefix, "--max-pin-age=168h")
	require.ErrorContains(t, err, warning)
	require.NoFileExists(t, prefix+".uc.cbor")
	require.NoFileExists(t, prefix+".tr.cbor")

	confirmation := filepath.Join(dir, "confirmation.json")
	require.NoError(t, writeUTBConfirmation(confirmation, entry.NetworkID, entry.Epoch, id))
	_, warnings, err = stage(prefix, "--max-pin-age=168h", "--pin-confirmation", confirmation)
	require.NoError(t, err)
	require.Empty(t, warnings)
	require.FileExists(t, prefix+".uc.cbor")
	require.FileExists(t, prefix+".tr.cbor")
}

// writeLocalCheckpoint stages the verified metadata used by restore-pin. The opaque state is read by the execution importer.
func writeLocalCheckpoint(t *testing.T, dir string) (*types.RootTrustBaseV2, [32]byte) {
	t.Helper()
	const height = 3
	chain := certifiedchain.New(t, 5, 0)
	header := &gethtypes.Header{Number: big.NewInt(height), Difficulty: big.NewInt(0), Root: common.Hash{7}}
	headerRaw, err := rlp.EncodeToBytes(header)
	require.NoError(t, err)
	ir := chain.InputRecord(0)
	ir.RoundNumber, ir.Hash, ir.BlockHash = height, header.Root.Bytes(), header.Hash().Bytes()
	tr := certifiedchain.Technical(height)
	uc := chain.Certify(chain.Signer, ir, tr, 7)
	uc.UnicitySeal.NetworkID = chain.TrustBase.NetworkID
	uc.UnicitySeal.Signatures = nil
	require.NoError(t, uc.UnicitySeal.Sign(chain.TrustBase.RootNodes[0].NodeID, chain.Signer))
	ucRaw, err := types.Cbor.Marshal(uc)
	require.NoError(t, err)
	trRaw, err := types.Cbor.Marshal(tr)
	require.NoError(t, err)
	evidence, err := (archive.BaseEvidence{Header: headerRaw, RootInput: []byte("root input"), UC: ucRaw, TR: trRaw}).Encode()
	require.NoError(t, err)
	entry, err := utb.BuildUnsigned(nil, utb.FromProjection(chain.TrustBase))
	require.NoError(t, err)
	id, err := entry.EntryID()
	require.NoError(t, err)
	entryRaw, err := entry.MarshalCBOR()
	require.NoError(t, err)
	bundle, err := types.EncodeTrustBaseBundle([][]byte{entryRaw})
	require.NoError(t, err)

	m := seed.Manifest{Format: seed.CheckpointFormat, ExecutionCheckpoint: &seed.ExecutionCheckpoint{Height: height}}
	m.Network.NetworkID, m.Network.UTBTipEpoch = uint32(entry.NetworkID), entry.Epoch
	m.Network.UTBGenesisID, m.Network.UTBTipID = hex0x(id[:]), hex0x(id[:])
	cp := &m.Checkpoint
	cp.PartitionID, cp.ShardID = uint32(uc.GetPartitionID()), fmt.Sprintf("%x", uc.GetShardID().Bytes())
	cp.RootEpoch, cp.RootRound, cp.ShardRound = uc.GetRootEpoch(), uc.GetRootRoundNumber(), ir.RoundNumber
	cp.BlockHash, cp.StateRoot, cp.ShardConf = hex0x(ir.BlockHash), hex0x(ir.Hash), hex0x(uc.ShardConfHash)
	cp.UC, cp.TR = seed.TipUCFile, seed.TipTRFile
	require.NoError(t, os.Mkdir(filepath.Join(dir, seed.CheckpointState), 0700))
	for _, file := range []struct {
		name string
		raw  []byte
	}{
		{seed.UTBFile, bundle}, {seed.TipUCFile, ucRaw}, {seed.TipTRFile, trRaw}, {seed.CheckpointEvidence, evidence},
		{seed.CheckpointState + "/" + seed.ManifestName, []byte("opaque execution manifest")},
	} {
		m.Files = append(m.Files, seed.File{Name: file.name, Size: int64(len(file.raw)), SHA256: fmt.Sprintf("%x", sha256.Sum256(file.raw))})
		require.NoError(t, os.WriteFile(filepath.Join(dir, file.name), file.raw, 0600))
	}
	manifest, err := m.Encode()
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, seed.ManifestName), manifest, 0600))
	require.NoError(t, util.WriteJsonFile(filepath.Join(dir, "trust-base.json"), chain.TrustBase))
	require.NoError(t, util.WriteJsonFile(filepath.Join(dir, "full-shard-conf.json"), chain.Full))
	return entry, id
}
