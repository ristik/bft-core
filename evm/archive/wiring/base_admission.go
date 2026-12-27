package archivewiring

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"

	gethtypes "github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/unicitynetwork/bft-core/core/archive"
	"github.com/unicitynetwork/bft-core/core/epoch/observation"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/evm/engineapi"
	"github.com/unicitynetwork/bft-core/evm/rootinput"
	"github.com/unicitynetwork/bft-go-base/types"
)

// ErrBaseAdmission means that the values that a client needs beside a certified block, the authorizing pair and the binding, aren't this node's own
// for the block. The block's hash doesn't cover them, so whoever supplied them can have changed them.
var ErrBaseAdmission = errors.New("the block's certificate pair or binding is not the one this node verifies")

// EvidenceBlock decodes the evidence of the block with this certified hash, in the form that a client reports it.
func EvidenceBlock(e archive.BaseEvidence, hash [32]byte) (engineapi.RetainedBlock, error) {
	var header gethtypes.Header
	if err := rlp.DecodeBytes(e.Header, &header); err != nil || header.Hash() != hash || header.Number == nil || !header.Number.IsUint64() {
		return engineapi.RetainedBlock{}, fmt.Errorf("%w: the header is not that of block %x", ErrBaseAdmission, hash)
	}
	var uc types.UnicityCertificate
	var tr certification.TechnicalRecord
	for _, p := range []struct {
		raw []byte
		v   any
	}{{e.UC, &uc}, {e.TR, &tr}} {
		if err := types.Cbor.Unmarshal(p.raw, p.v); err != nil {
			return engineapi.RetainedBlock{}, fmt.Errorf("%w: %w", ErrBaseAdmission, err)
		}
		if again, err := types.Cbor.Marshal(p.v); err != nil || !bytes.Equal(again, p.raw) {
			return engineapi.RetainedBlock{}, fmt.Errorf("%w: the pair is not canonical", ErrBaseAdmission)
		}
	}
	if raw := e.OriginalQualityPair; len(raw) != 0 {
		if _, err := certification.CheckQualityPair(&uc, &tr, raw); err == nil {
			tr.QualityPair = bytes.Clone(raw)
		}
	}
	return engineapi.RetainedBlock{Number: header.Number.Uint64(), ParentHash: header.ParentHash, Extra: header.Extra, RootInput: e.RootInput,
		Certificate: &uc, TechnicalRecord: &tr}, nil
}

// PairConfig is the paired-execution configuration of a node with this history.
func (h *PinHistory) PairConfig(executionGenesis [32]byte) *engineapi.PairConfig {
	return engineapi.NewPairConfig(uint64(h.network), h.Verified().Genesis(), executionGenesis, h.Activated)
}

// BaseAdmission verifies the authorizing pair of the pinned block and derives what a client must hold for it: the binding and the witnesses. The
// certified hash covers the header, the header covers the root input, and the root input names the pair: the pair must be authentic under its
// own root epoch, in an ordinary round, and exactly the one that this root input is of. b is from the evidence of a seed (the header is checked
// there) or from the node's own client, which reports the header of the pinned hash.
//
// It doesn't derive the root input from the registry at the parent. That needs the client's state and the root's records and follows when the base
// is installed (Adapter.CheckBlockBinding, Adapter.AdmitHead).
func (h *PinHistory) BaseAdmission(ctx context.Context, hash [32]byte, b engineapi.RetainedBlock, executionGenesis [32]byte,
	ordinary func(epoch, round uint64) error) (engineapi.ImportAdmission, error) {
	refuse := func(err error) (engineapi.ImportAdmission, error) {
		return engineapi.ImportAdmission{}, fmt.Errorf("%w: block %d: %w", ErrBaseAdmission, b.Number, err)
	}
	if ordinary == nil {
		return engineapi.ImportAdmission{}, fmt.Errorf("%w: the root epochs' intervals are needed", ErrConfig)
	}
	if b.Number < 2 || b.Certificate == nil || b.TechnicalRecord == nil {
		return refuse(errors.New("incomplete, or before block 2"))
	}
	if commitment := sha256.Sum256(b.RootInput); !bytes.Equal(commitment[:], b.Extra) {
		return refuse(errors.New("the root input is not the one that the block commits to"))
	}
	o, err := rootinput.AuthenticateHistoricalObservationV2(ctx, h.observation(), b.Certificate, b.TechnicalRecord)
	if err != nil {
		return refuse(err)
	}
	if err := ordinary(o.Origin().RootEpoch, o.Origin().RootRound); err != nil {
		return refuse(err)
	}
	input, err := o.CertifiedInput(b.ParentHash, b.RootInput)
	if err != nil {
		return refuse(err)
	}
	admission, err := h.PairConfig(executionGenesis).ImportAdmission(input, b.ParentHash, b.Number-1, hash)
	if err != nil {
		return refuse(err)
	}
	return admission, nil
}

func (h *PinHistory) observation() observation.ObservationContextV2 {
	return observation.ObservationContextV2{NetworkID: h.network, PartitionID: h.partition, ShardID: h.shard,
		ShardConfHash: h.active, ConfForEpoch: h.confForEpoch, RootEpoch: h.anchor, TrustBases: h, EpochAuthority: h}
}

// BaseAdmissionClient is the client side of the admission before a base is requested. Production supplies *engineapi.Adapter.
type BaseAdmissionClient interface {
	Retained(context.Context, [32]byte) (engineapi.RetainedBlock, error)
	AdmitImported(context.Context, *engineapi.PairConfig, engineapi.ImportAdmission) error
}

// importAgain is what the operator does about a client that holds the right block with the wrong companion.
const importAgain = "import the block again into a new data directory of the execution client and repeat this command; if it is refused again, take the checkpoint from another source"

// AdmitBaseClient runs the admission of the pinned block in the client. CheckBaseClient comes first: the client is exactly at the block. Head and
// finality don't show whether the client holds what the next start needs, and an import stores that beside the block. Nothing is written here, and
// the client keeps nothing of it either: it admits its head again after each of its restarts.
func (h *PinHistory) AdmitBaseClient(ctx context.Context, client BaseAdmissionClient, hash, executionGenesis [32]byte, ordinary func(epoch, round uint64) error) error {
	b, err := client.Retained(ctx, hash)
	if err == nil {
		var admission engineapi.ImportAdmission
		if admission, err = h.BaseAdmission(ctx, hash, b, executionGenesis, ordinary); err == nil {
			err = client.AdmitImported(ctx, h.PairConfig(executionGenesis), admission)
		}
	}
	switch {
	case err == nil:
		return nil
	case unusableImport(err):
		return fmt.Errorf("%w: the execution client is at the pinned block %x but cannot go on from it: %w. To repair it, %s", ErrPin, hash, err, importAgain)
	default: // no answer, or a client of another network: importing again doesn't help
		return fmt.Errorf("admitting the execution client's head: %w", err)
	}
}

// unusableImport is true for a refusal that only another import changes.
func unusableImport(err error) bool {
	for _, target := range []error{ErrBaseAdmission, engineapi.ErrAdmissionRefused, engineapi.ErrAdmissionInput, engineapi.ErrPairCompanion, engineapi.ErrCompanionWitnesses} {
		if errors.Is(err, target) {
			return true
		}
	}
	return false
}
