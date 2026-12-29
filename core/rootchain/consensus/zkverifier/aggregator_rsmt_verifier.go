package zkverifier

import (
	"fmt"

	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/zkverifier/rsmt"
)

// AggregatorRSMTVerifier verifies Radix SMT consistency proofs produced by
// the Rust aggregator's `rsmt` crate (proof type "aggregator_rsmt_v1").
//
// The verifier is pure Go, always compiled in (no build tag, no FFI). It
// recomputes both the pre- and post-insertion SMT roots from the envelope
// and checks them against the claimed InputRecord.PreviousHash / Hash.
//
// See rootchain/consensus/zkverifier/rsmt for the canonical wire format.
type AggregatorRSMTVerifier struct{}

// NewAggregatorRSMTVerifier constructs a stateless RSMT consistency verifier.
// No configuration or verification key is required — the consistency proof
// is self-contained and verified against root hashes from the InputRecord.
func NewAggregatorRSMTVerifier() *AggregatorRSMTVerifier {
	return &AggregatorRSMTVerifier{}
}

// VerifyProof requires the caller to supply the round's reference time via VerifyProofAt.
func (v *AggregatorRSMTVerifier) VerifyProof(_ []byte, _ []byte, _ []byte, _ []byte) error {
	return ErrReferenceTimeRequired
}

// VerifyProofAt is VerifyProof with the round's reference time (InputRecord.Timestamp), from which the stored values of the new leaves are
// derived (rsmt.LeafValue).
func (v *AggregatorRSMTVerifier) VerifyProofAt(proof []byte, previousStateRoot []byte, newStateRoot []byte, _ []byte, referenceTime uint64) error {
	return v.verify(proof, previousStateRoot, newStateRoot, referenceTime, nil)
}

// The request path supplies the signed count. Standalone verification has only the envelope.
func (v *AggregatorRSMTVerifier) verify(proof, previousStateRoot, newStateRoot []byte, referenceTime uint64, blockSize *uint64) error {
	env, err := rsmt.DecodeEnvelope(proof)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidProofFormat, err)
	}
	if blockSize != nil && uint64(len(env.Leaves)) != *blockSize {
		return fmt.Errorf("%w: envelope has %d leaves, request block size is %d", ErrProofVerificationFailed, len(env.Leaves), *blockSize)
	}
	oldRoot, err := rsmt.RootFromBytes(previousStateRoot)
	if err != nil {
		return fmt.Errorf("%w: previous state root: %v", ErrInvalidProofFormat, err)
	}
	newRoot, err := rsmt.RootFromBytes(newStateRoot)
	if err != nil {
		return fmt.Errorf("%w: new state root: %v", ErrInvalidProofFormat, err)
	}
	// The aggregator represents an empty tree by a zero digest. Keep the signed
	// bytes intact and translate only at the RSMT verification boundary.
	if oldRoot.Hash == [32]byte{} {
		oldRoot.Set = false
	}
	if newRoot.Hash == [32]byte{} {
		newRoot.Set = false
	}
	if err := rsmt.Verify(env, oldRoot, newRoot, referenceTime); err != nil {
		return fmt.Errorf("%w: %v", ErrProofVerificationFailed, err)
	}
	return nil
}

// ProofType returns ProofTypeAggregatorRSMTv1.
func (*AggregatorRSMTVerifier) ProofType() ProofType {
	return ProofTypeAggregatorRSMTv1
}

// IsEnabled reports that aggregator RSMT verification is active.
func (*AggregatorRSMTVerifier) IsEnabled() bool {
	return true
}
