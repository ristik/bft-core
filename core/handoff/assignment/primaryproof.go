package assignment

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/unicitynetwork/bft-go-base/types"
)

// A primary candidate's EVM proof travels in the Freeze companion beside the candidate preimage: the storage-proof witness of the election
// and custody state at the frozen parent P (rootchain/evmstate), and the EVM possession proofs whose set the election committed. It is
// retained with the companion, so a replay judges the same bytes.

const (
	// MaxPrimaryWitnessBytes bounds the witness; MaxPrimaryProofBytes the whole proof (the witness plus up to MaxPrimaryPoPs signatures, each at most
	// 8+33+65+16 bytes, plus 1,024 of structure): 512 KiB + 31,232 + 1,024 = 556,544 bytes.
	MaxPrimaryWitnessBytes = 512 << 10
	MaxPrimaryProofBytes   = MaxPrimaryWitnessBytes + MaxPrimaryPoPs*(8+33+65+16) + 1024
	// MaxPrimaryPoPs is the committee ceiling: a native resource bound of 256 (owner §49), independent of the B1 registry's 16.
	MaxPrimaryPoPs = 256
)

// ErrPrimaryProofEncoding reports a proof that is oversized, not canonical or malformed.
var ErrPrimaryProofEncoding = errors.New("evmassign: invalid primary proof encoding")

// PrimaryProof is the evidence a primary candidate carries for its Election result.
type PrimaryProof struct {
	_       struct{} `cbor:",toarray"`
	Witness []byte
	PoPs    []EVMPoP
}

// Encode is the one canonical encoding.
func (p PrimaryProof) Encode() ([]byte, error) {
	if len(p.Witness) == 0 || len(p.Witness) > MaxPrimaryWitnessBytes || len(p.PoPs) == 0 || len(p.PoPs) > MaxPrimaryPoPs {
		return nil, ErrPrimaryProofEncoding
	}
	b, err := types.Cbor.Marshal(p)
	if err != nil || len(b) > MaxPrimaryProofBytes {
		return nil, ErrPrimaryProofEncoding
	}
	return b, nil
}

// DecodePrimaryProof accepts exactly one canonical encoding.
func DecodePrimaryProof(raw []byte) (PrimaryProof, error) {
	var p PrimaryProof
	if len(raw) == 0 || len(raw) > MaxPrimaryProofBytes {
		return p, ErrPrimaryProofEncoding
	}
	if err := types.Cbor.Unmarshal(raw, &p); err != nil {
		return PrimaryProof{}, errors.Join(ErrPrimaryProofEncoding, err)
	}
	canonical, err := p.Encode()
	if err != nil || !bytes.Equal(canonical, raw) {
		return PrimaryProof{}, fmt.Errorf("%w: not canonical", ErrPrimaryProofEncoding)
	}
	return p, nil
}

// EncodePoPs is the one canonical encoding of a primary candidate's EVM possession proofs, as a plan carries them before the witness exists.
func EncodePoPs(pops []EVMPoP) ([]byte, error) {
	if len(pops) == 0 || len(pops) > MaxPrimaryPoPs {
		return nil, ErrPrimaryProofEncoding
	}
	return types.Cbor.Marshal(pops)
}

// DecodePoPs accepts exactly that encoding.
func DecodePoPs(raw []byte) ([]EVMPoP, error) {
	if len(raw) == 0 || len(raw) > MaxPrimaryProofBytes {
		return nil, ErrPrimaryProofEncoding
	}
	var pops []EVMPoP
	if err := types.Cbor.Unmarshal(raw, &pops); err != nil {
		return nil, errors.Join(ErrPrimaryProofEncoding, err)
	}
	canonical, err := EncodePoPs(pops)
	if err != nil || !bytes.Equal(canonical, raw) {
		return nil, fmt.Errorf("%w: not canonical", ErrPrimaryProofEncoding)
	}
	return pops, nil
}

// EVMPoP is one member's possession proof for the EVM-side publication: its EVM key and a signature by it over PoPDigest.
type EVMPoP struct {
	_         struct{} `cbor:",toarray"`
	ID        uint64
	EVMKey    []byte
	Signature []byte
}
