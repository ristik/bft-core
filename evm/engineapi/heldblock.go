package engineapi

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"github.com/unicitynetwork/bft-core/core/shardnode"
	"github.com/unicitynetwork/bft-core/evm/rootinput"
)

// ErrHeldCompanion is returned when the companion the execution client retains under a block's exact hash is missing, incomplete, or not what this
// node derives for that block from its own authenticated history (bft-core#1502).
var ErrHeldCompanion = errors.New("engineapi: the companion the execution client retains for the block is not this node's own derivation")

// CheckHeldBlock is the check of a block that the execution client already holds and recovery does not import again: everything CheckBlockBinding
// verifies of the certified block, and then the seal companion the client retains under the block's exact hash. Its witnessed authorization is
// authenticated again and its root input and committed companion data must be this node's own historical derivation, and its stored pair binding
// must be the binding this node derives from the pair's pins, genesis, the block's parent and that derivation, with the recorded subject checked
// by kind: the digest of the block's build attributes for a build, the block hash for an import. Read-only; a block that fails it is not passed.
// A client without the pair binding retains no such companion and gets the block binding only.
func (a *Adapter) CheckHeldBlock(ctx context.Context, b shardnode.Block, p shardnode.RoundParams) error {
	err := a.checkHeldBlock(ctx, b, p)
	if errors.Is(err, ErrHeldCompanion) {
		// not judged invalid: the block is certified, what is missing or different is the client's local evidence, and recovery waits (or the
		// operator restores the client) instead of passing it
		return fmt.Errorf("%w: %w", shardnode.ErrBlockBindingUnavailable, err)
	}
	return err
}

func (a *Adapter) checkHeldBlock(ctx context.Context, b shardnode.Block, p shardnode.RoundParams) error {
	var input rootinput.ResultV2
	if err := a.checkBlockBinding(ctx, b, p, &input); err != nil {
		return err
	}
	if a.pair == nil {
		if a.verifier.QualityVerifier != nil {
			return fmt.Errorf("%w: governed held block requires a local binding", ErrHeldCompanion)
		}
		return nil
	}
	if err := a.ensurePairPins(ctx); err != nil {
		return err
	}
	envelope, err := DecodeBlock(b)
	if err != nil {
		return err
	}
	payload := envelope.ExecutionPayload
	stored, err := a.eth.storedCompanion(ctx, fmt.Sprintf("0x%x", b.Hash))
	if err != nil {
		return fmt.Errorf("%w: %w", shardnode.ErrBlockBindingUnavailable, err)
	}
	uc, tr, err := decodeSealCompanionWitnesses(stored.Witnesses)
	if err != nil {
		return fmt.Errorf("%w: stored witnesses: %w", ErrHeldCompanion, err)
	}
	// the stored authorization is authenticated again and derives the same input as the archive's
	storedParams := p
	storedParams.AuthorizingCertificate, storedParams.AuthorizingTechnicalRecord = uc, tr
	derived, err := a.deriveV2(a.HistoricalContext(ctx), storedParams, uc, tr)
	if err != nil {
		return fmt.Errorf("%w: stored authorization: %w", ErrHeldCompanion, err)
	}
	if !bytes.Equal(derived.Encoded, input.Encoded) || !bytes.Equal(stored.RootInput, input.Encoded) {
		return fmt.Errorf("%w: stored root input differs from the historical derivation", ErrHeldCompanion)
	}
	if !bytes.Equal(stored.B1Update, input.B1Update) || !bytes.Equal(stored.Records, input.RecordsImport) {
		return fmt.Errorf("%w: stored companion data differs from the historical derivation", ErrHeldCompanion)
	}
	if stored.QualityProof != nil {
		if err := checkQualityProof(stored.QualityProof, derived.Observation.TechnicalRecord().QualityPair); err != nil {
			return fmt.Errorf("%w: %w", ErrHeldCompanion, err)
		}
	}
	if !bytes.Equal(stored.QualityProof, envelope.SealCompanion.QualityProof) {
		return fmt.Errorf("%w: stored quality proof differs from certified block", ErrHeldCompanion)
	}
	recorded, err := DecodePairBinding(stored.Binding)
	if err != nil {
		return fmt.Errorf("%w: stored binding: %w", ErrHeldCompanion, err)
	}
	var subject [32]byte
	switch recorded.Kind {
	case PairImport:
		subject = [32]byte(payload.BlockHash)
	case PairBuild:
		parentHeader, err := a.eth.GetBlockByHash(ctx, toData32OrZero(p.Parent.Hash))
		if err != nil {
			return fmt.Errorf("%w: parent header: %w", shardnode.ErrBlockBindingUnavailable, err)
		}
		collector, err := a.collectorFor(ctx, p.Parent)
		if err != nil {
			return fmt.Errorf("%w: resolving parent fee state: %w", shardnode.ErrBlockBindingUnavailable, err)
		}
		attrs, err := DeriveAttributesV2Checked(input.Input, ParentHeader{Timestamp: uint64(parentHeader.Timestamp)}, collector)
		if err != nil {
			return fmt.Errorf("%w: build attributes: %w", ErrHeldCompanion, err)
		}
		if subject, err = AttributesDigest(uint64(payload.Timestamp), [32]byte(payload.PrevRandao), [20]byte(payload.FeeRecipient), attrs.ParentBeaconBlockRoot); err != nil {
			return err
		}
	default:
		return fmt.Errorf("%w: stored binding has subject kind %d", ErrHeldCompanion, recorded.Kind)
	}
	var parentHash [32]byte
	copy(parentHash[:], p.Parent.Hash)
	want, err := a.pair.newPairBinding(input, pairParent{Hash: parentHash, Number: p.Parent.Number}, recorded.Kind, subject)
	if err != nil {
		return err
	}
	raw, err := want.Encode()
	if err != nil {
		return err
	}
	if !bytes.Equal(raw, stored.Binding) {
		return fmt.Errorf("%w: stored binding differs from the binding derived for block %d", ErrHeldCompanion, b.Number)
	}
	return nil
}

func toData32OrZero(h []byte) data32 {
	var d data32
	copy(d[:], h)
	return d
}
