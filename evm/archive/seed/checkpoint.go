package seed

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"strings"

	gethtypes "github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/unicitynetwork/bft-go-base/types"

	"github.com/unicitynetwork/bft-core/core/archive"
	q3format "github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
)

const (
	CheckpointFormat   = "unicity.seed.v2"
	CheckpointEvidence = "checkpoint-evidence.cbor"
	CheckpointState    = "state"

	maxActivationBytes = 4 << 20 // the restore command's per-bundle limit
	// Week-scale epochs and activation bundles of tens of KiB fit many years
	// of history in these bounds on evidence loaded before authentication.
	maxCheckpointUTBBytes        = 8 << 20
	maxActivationsTotal          = 32 << 20
	maxCheckpointFileBytes       = 128 << 20
	maxCheckpointBytes     int64 = 64 << 30
	maxCheckpointFiles           = 8192
)

// ExecutionCheckpoint describes the EVM export. The block hash and state root are in the
// manifest's certified Checkpoint. Height is checked against the RLP header for that hash.
type ExecutionCheckpoint struct {
	Height uint64 `json:"height"`
}

func activationName(epoch uint64) string {
	return fmt.Sprintf("activation-%d.cbor", epoch)
}

// decodeCheckpointManifest validates all paths and limits before a caller stages anything.
// The listing is ordered: v1 evidence, header, activation bundles in order, then state files
// sorted by name. State filenames are opaque, but must be safe flat filename components.
func decodeCheckpointManifest(raw []byte, limit int64) (*Manifest, error) {
	m, err := decodeManifest(raw)
	if err != nil {
		return nil, err
	}
	if m.Format != CheckpointFormat || m.ExecutionCheckpoint == nil || m.ExecutionCheckpoint.Height < 2 {
		return nil, refuse("expected a format 2 manifest with an execution checkpoint at height 2 or later")
	}
	if m.Checkpoint.RootEpoch == 0 || m.Checkpoint.RootEpoch > maxCheckpointFiles || len(m.Files) > maxCheckpointFiles {
		return nil, refuse("checkpoint epoch or file count exceeds the manifest limits")
	}
	if limit <= 0 || limit > maxCheckpointBytes {
		return nil, refuse("checkpoint byte limit must be within 1..%d", maxCheckpointBytes)
	}
	evidenceCount := m.evidenceCount()
	if len(m.Files) <= evidenceCount {
		return nil, refuse("missing checkpoint evidence or execution state files")
	}
	var total, activationBytes int64
	var previousStateName string
	var stateManifest bool
	for i, f := range m.Files {
		var max int64
		switch {
		case i < len(PayloadFiles):
			want := PayloadFiles[i]
			if f.Name != want {
				return nil, refuse("manifest file %d is %q, want %q", i, f.Name, want)
			}
			max = fileLimits[want]
			if want == UTBFile {
				max = maxCheckpointUTBBytes
			}
		case i == len(PayloadFiles):
			if f.Name != CheckpointEvidence {
				return nil, refuse("missing %s", CheckpointEvidence)
			}
			max = archive.MaxBaseEvidenceBytes
		case i < evidenceCount:
			want := activationName(uint64(i-len(PayloadFiles)) + 1)
			if f.Name != want {
				return nil, refuse("manifest file %d is %q, want %q", i, f.Name, want)
			}
			max = maxActivationBytes
		default:
			if _, ok := checkpointStateFile(f.Name); !ok || f.Name <= previousStateName {
				return nil, refuse("invalid, duplicate or out of order state file %q", f.Name)
			}
			previousStateName = f.Name
			stateManifest = stateManifest || f.Name == CheckpointState+"/"+ManifestName
			max = maxCheckpointFileBytes
		}
		if err := checkFile(f, max); err != nil {
			return nil, err
		}
		total += f.Size
		if total > limit {
			return nil, refuse("checkpoint exceeds the %d byte limit", limit)
		}
		if i > len(PayloadFiles) && i < evidenceCount {
			activationBytes += f.Size
			if activationBytes > maxActivationsTotal {
				return nil, refuse("activation bundles exceed the %d byte limit", maxActivationsTotal)
			}
		}
	}
	if !stateManifest {
		return nil, refuse("missing %s/%s", CheckpointState, ManifestName)
	}
	return m, nil
}

func (m *Manifest) evidenceCount() int {
	return len(PayloadFiles) + int(m.Checkpoint.RootEpoch) // header plus one bundle per epoch starting at 2
}

func checkpointStateFile(path string) (string, bool) {
	name, ok := strings.CutPrefix(path, CheckpointState+"/")
	if !ok || len(name) == 0 || len(name) > 128 || name[0] == '.' {
		return "", false
	}
	for _, c := range name {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_') {
			return "", false
		}
	}
	return name, true
}

// verifyCheckpointEvidence checks the evidence of a checkpoint under the deployment's protocol tuple: the pinned one, or with the zero tuple the
// default a root without a pin takes (HistoryProtocol). The evidence never selects it.
func verifyCheckpointEvidence(raw []byte, m *Manifest, files map[string][]byte, pins Pins, genesis *types.RootTrustBaseV1, protocol q3format.ProtocolConfig) (*Verified, *RestorePin, error) {
	v, err := verifyEvidence(raw, m, m.Files[:m.evidenceCount()], files, pins)
	if err != nil {
		return nil, nil, err
	}
	// The certificate authenticates the header and height here. restore-pin
	// verifies the complete authorizing pair before deriving local admission.
	evidence, err := archive.DecodeBaseEvidence(files[CheckpointEvidence])
	if err != nil {
		return nil, nil, refuse("decoding checkpoint admission evidence: %v", err)
	}
	var header gethtypes.Header
	if err := rlp.DecodeBytes(evidence.Header, &header); err != nil {
		return nil, nil, refuse("decoding the checkpoint header: %v", err)
	}
	if header.Number == nil || !header.Number.IsUint64() || header.Number.Uint64() != m.ExecutionCheckpoint.Height ||
		!bytes.Equal(header.Hash().Bytes(), v.UC.InputRecord.BlockHash) || !bytes.Equal(header.Root.Bytes(), v.UC.InputRecord.Hash) {
		return nil, nil, refuse("the checkpoint header does not match the certified block and manifest height")
	}
	if raw := evidence.ResultingQualityPair; len(raw) != 0 {
		if _, err := certification.CheckQualityPair(v.UC, v.TR, raw); err == nil {
			v.TR.QualityPair = bytes.Clone(raw)
		}
	}
	pin, err := ResolveRestorePin(v, genesis, protocol, checkpointActivations(v), pins.ShardConf)
	if err != nil {
		return nil, nil, err
	}
	return v, pin, nil
}

func checkpointActivations(v *Verified) [][]byte {
	var bundles [][]byte
	for epoch := uint64(2); epoch <= v.UC.GetRootEpoch(); epoch++ {
		bundles = append(bundles, v.Files[activationName(epoch)])
	}
	return bundles
}

// copyCheckpointFile streams an opaque file and checks the length and digest. Callers must
// publish the destination only on success. A reader longer than the expected size is refused.
func copyCheckpointFile(dst io.Writer, src io.Reader, f File) error {
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(dst, h), io.LimitReader(src, f.Size))
	if err != nil {
		return err
	}
	var extra [1]byte
	if _, err := io.ReadFull(src, extra[:]); err != io.EOF {
		if err != nil {
			return err
		}
		return refuse("%s is longer than its manifest size", f.Name)
	}
	if n != f.Size || !strings.EqualFold(hex.EncodeToString(h.Sum(nil)), f.SHA256) {
		return refuse("%s does not match its manifest size and digest", f.Name)
	}
	return nil
}
