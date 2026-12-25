// Package b1registry pins the registry artifact used by fresh B1 deployments.
// It supplies the runtime bytecode and storage layout for genesis and admission.
package b1registry

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/unicitynetwork/bft-core/evm/registry/projection"
)

const Source = "ristik/unicity-pos-contracts@06167f93ac97c1ce094f4691f14a47a681934f5e:artifacts/seal-registry.json"
const CodeHashHex = "0x93dae8b0e730c861e66468a0ff109395190b7f5292da4a19a6f9515fd15c1841"

// MaxMeasuredEpochs is the most epochs per update the runtime's G_rest was measured for (contracts B1GenesisBuilder: UnmeasuredB above 2).
const MaxMeasuredEpochs uint64 = b1state.MinEpochsPerUpdate

var ErrArtifact = errors.New("b1registry: registry artifact or profile differs from pin")

//go:embed seal-registry.json
var artifact []byte

// CompilerHash commits the exact compiler object in the immutable artifact.
func CompilerHash() [32]byte {
	return sha256.Sum256([]byte(`{"solc":"0.8.37","evm_version":"cancun","optimizer":true,"optimizer_runs":200,"via_ir":true,"bytecode_hash":"none","cbor_metadata":false}`))
}

//go:embed quality-seal-registry.json
var qualityArtifact []byte

// QualityCodeHashHex identifies the governed SealRegistry with a mandatory gate receipt and the block-hash history.
const QualityCodeHashHex = "0x0907f0e1f8657d243b055053d2200fd3703cb450900f9cbffe15ab32b3653257"

const QualitySource = "ristik/unicity-pos-contracts@a74b54d68d3d119fc5a9aaa9414fb0714c620900:artifacts/seal-registry.json"

// SourceFor identifies the immutable compiler artifact selected by the profile.
func SourceFor(hash [32]byte) (string, error) {
	switch hash {
	case common.HexToHash(CodeHashHex):
		return Source, nil
	case common.HexToHash(QualityCodeHashHex):
		return QualitySource, nil
	default:
		return "", ErrArtifact
	}
}

func Runtime() ([]byte, error) { return RuntimeFor(common.HexToHash(CodeHashHex)) }

// RuntimeFor accepts only the two reviewed compiler artifacts. The shard's
// authenticated profile selects the layout, never a caller-provided bytecode file.
func RuntimeFor(hash [32]byte) ([]byte, error) {
	raw, digest, selector := artifact, "df52dd8c34fb938a7ff9040f51f0107b2ead35748bef5fe73ad4fb83abedfff4", "0x724236c0"
	source, err := SourceFor(hash)
	if err != nil {
		return nil, err
	}
	quality := source == QualitySource
	if quality {
		raw, digest, selector = qualityArtifact, "1720257ad7ec0132eb7d701fa9d1fd2ac166d6b90382644c2061021eda405848", "0xc9e67fac"
	}
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:]) != digest {
		return nil, ErrArtifact
	}
	var a struct {
		Profile         string
		RuntimeBytecode hexutil.Bytes
		CodeHash        common.Hash
		OpenSelector    string
		SlotKeys        []struct {
			Name string
			Key  common.Hash
		}
	}
	if json.Unmarshal(raw, &a) != nil || a.Profile != "sealRegistry" || a.CodeHash != hash || crypto.Keccak256Hash(a.RuntimeBytecode) != a.CodeHash || a.OpenSelector != selector {
		return nil, ErrArtifact
	}
	names := append(b1state.OperationalSlots(), b1state.RecordSlots()...)
	if quality {
		names = append(names, "quality.receipt")
	}
	names = append(names, "b1.network", "b1.format", "b1.profileHash", "b1.initialized", "b1.genesisEpoch", "b1.importedTipEpoch", "b1.originReady")
	if quality {
		names = append(names, "history.count")
	}
	if len(names) != len(a.SlotKeys) {
		return nil, ErrArtifact
	}
	for i, n := range names {
		if a.SlotKeys[i].Name != n || a.SlotKeys[i].Key != common.Hash(b1state.FixedSlot(n)) {
			return nil, ErrArtifact
		}
	}
	return append([]byte(nil), a.RuntimeBytecode...), nil
}

// MinRestGas is the frozen G_rest allowance the profile must reserve for an update of b epochs: the measured base plus the per-epoch term.
// Measured on the permanent-layout runtime under forge's EVM with 16-member entries: ureth re-measures
// under the real client.
func MinRestGas(b uint64) uint64 { return 1_150_000 + 250_000*b }

// MinRestGasFor is MinRestGas of the given runtime. The governed one also appends the parent block's hash to its history in every
// open, and stores the history's root and count under each imported epoch.
func MinRestGasFor(runtime [32]byte, b uint64) uint64 {
	if runtime == common.HexToHash(QualityCodeHashHex) {
		return 1_350_000 + 300_000*b
	}
	return MinRestGas(b)
}

// ValidateProfile enforces the measured envelope, independently of caller-supplied pins.
func ValidateProfile(p b1state.Profile) error {
	if err := p.Validate(); err != nil {
		return err
	}
	k, _, _, _ := p.Bounds()
	if k > MaxMeasuredEpochs || p.CompilerHash != CompilerHash() || p.RestGas < MinRestGasFor(p.RuntimeHash, p.MaxEpochsPerUpdate) {
		return ErrArtifact
	}
	if p.RuntimeHash == common.HexToHash(QualityCodeHashHex) && (p.SystemGas != b1state.GovernedSystemGas || p.HRecords != 16 || p.HookRecordGas != b1state.GovernedRecordGas || p.ElectGas != b1state.GovernedElectGas) {
		return ErrArtifact
	}
	_, err := RuntimeFor(p.RuntimeHash)
	return err
}
