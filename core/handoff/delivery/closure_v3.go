package handoffdelivery

import (
	"bytes"
	"crypto/sha256"

	"github.com/unicitynetwork/bft-core/core/handoff"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-go-base/types"
)

const witnessV3Tag = "UNICITY_P85_CLOSURE_WITNESS_V3"

// WitnessV3 is the terminal handoff of a Q3 (V3 body) epoch as a P85 closure witness: the old committee's commit proof, the canonical V3
// body it commits to, the committed checkpoint and the candidate preimage (empty for a root-only change). It is not a Bundle: the V2
// bundle's body is a different type with a different identity, and a V3 activation is never archived as one. It carries no readiness
// receipts: they authorise the activation, which the history has verified, and the closure facts do not depend on them.
type WitnessV3 struct {
	_         struct{} `cbor:",toarray"`
	Tag       string
	Proof     handoff.OldCommitProof
	Body      []byte // q3format.BodyV3.Encode()
	Snapshot  *abdrc.CommittedBlock
	Candidate []byte
}

// EncodeWitnessV3 is the canonical witness bytes.
func EncodeWitnessV3(w WitnessV3) ([]byte, error) {
	w.Tag = witnessV3Tag
	return types.Cbor.Marshal(w)
}

// DecodeWitnessV3 reports whether raw is a V3 witness; a V2 bundle is not (its first element is the proof, not the tag).
func DecodeWitnessV3(raw []byte) (WitnessV3, bool) {
	var w WitnessV3
	if err := types.Cbor.Unmarshal(raw, &w); err != nil || w.Tag != witnessV3Tag {
		return WitnessV3{}, false
	}
	if canonical, err := types.Cbor.Marshal(w); err != nil || !bytes.Equal(canonical, raw) {
		return WitnessV3{}, false // only the canonical bytes are a witness: one witness, one encoding
	}
	return w, true
}

// decodeWitnessV3Copy is a deep copy, so the caller's witness keeps its signatures.
func decodeWitnessV3Copy(w WitnessV3) (WitnessV3, error) {
	raw, err := EncodeWitnessV3(w)
	if err != nil {
		return WitnessV3{}, err
	}
	c, ok := DecodeWitnessV3(raw)
	if !ok {
		return WitnessV3{}, ErrBundle
	}
	return c, nil
}

// WitnessV3Identity is the digest of what the witness commits to without the signature sets (each root holds the quorum it happened to
// collect) and the order of the snapshot's shard entries.
func WitnessV3Identity(w WitnessV3) ([32]byte, error) {
	c, err := decodeWitnessV3Copy(w)
	if err != nil {
		return [32]byte{}, err
	}
	stripSignatures(&c.Proof, c.Snapshot)
	stripped, err := types.Cbor.Marshal(c)
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(stripped), nil
}
