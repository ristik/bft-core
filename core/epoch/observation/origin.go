package observation

import (
	"bytes"
	"crypto/sha256"
	"fmt"

	canonicalcbor "github.com/unicitynetwork/bft-core/core/encoding/canonicalcbor"
	epochtrust "github.com/unicitynetwork/bft-core/core/epoch/trust"
)

// ShardInputRecord is the enshrined-EVM shard input record IR = (n,e,h',h,t,h_b)
// from evm-partition.tex §"Rounds and Blocks", plus the fields the
// underlying types.InputRecord always carries. Only the fields listed in
// the profile enter the canonical body; the rest are validated but not
// re-committed here.
type ShardInputRecord struct {
	Round        uint64 // n  — shard round
	Epoch        uint64 // e  — shard epoch
	PreviousHash []byte // h' — previous execution state root (nil only at genesis)
	Hash         []byte // h  — resulting execution state root (nil only at genesis)
	Timestamp    uint64 // t  — reference time of the authorizing certificate
	BlockHash    []byte // h_b — Ethereum block hash, nil iff quiet
}

// TechnicalRecord mirrors certification.TechnicalRecord. TE_- authorizes
// the next shard round; the canonical root input commits its hash via
// TRHash and also carries the record itself in companion data.
type TechnicalRecord struct {
	Round    uint64
	Epoch    uint64
	Leader   string
	StatHash []byte
	FeeHash  []byte
}

// RootOrigin is O_- : everything the seal feed imports from the committed
// certification statement authorizing the shard round, with every
// signature and transport proof excluded. Two certificates that authenticate
// the same statement with different valid signature subsets or transport
// encodings MUST produce a byte-identical RootOrigin (see
// TestAlternateSignatureSubsetsAgree).
type RootOrigin struct {
	NetworkID       uint64 // alpha
	RootRound       uint64 // r   = UnicitySeal.RootChainRoundNumber
	RootEpoch       uint64 //       UnicitySeal.Epoch
	ReferenceTime   uint64 // t_r = UnicitySeal.Timestamp
	UnicityTreeRoot []byte // u   = UnicitySeal.Hash
	IR              ShardInputRecord
	TRHash          []byte // hash of TE_- (UC.TRHash)
	ShardConfHash   []byte // certified configuration commitment (UC.ShardConfHash)
}

// CanonicalFields returns O_- as a deterministic CBOR array in the field
// order fixed by the profile. This is the signature-free body; it never
// contains a signature map, a shard-tree path or a unicity-tree path.
func (o RootOrigin) CanonicalFields() canonicalcbor.Array {
	return canonicalcbor.Array{
		canonicalcbor.Uint(o.NetworkID),
		canonicalcbor.Uint(o.RootRound),
		canonicalcbor.Uint(o.RootEpoch),
		canonicalcbor.Uint(o.ReferenceTime),
		canonicalcbor.Bytes(o.UnicityTreeRoot),
		canonicalcbor.Array{
			canonicalcbor.Uint(o.IR.Round),
			canonicalcbor.Uint(o.IR.Epoch),
			canonicalcbor.Bytes(o.IR.PreviousHash), // 32 bytes; at genesis, the pinned genesis commitment (never null)
			canonicalcbor.Bytes(o.IR.Hash),         // 32 bytes; at genesis, the pinned genesis commitment (never null)
			canonicalcbor.Uint(o.IR.Timestamp),
			canonicalcbor.OptionalBytes(o.IR.BlockHash), // null iff quiet (h_b = ⊥)
		},
		canonicalcbor.Bytes(o.TRHash),
		canonicalcbor.Bytes(o.ShardConfHash),
	}
}

// Encode returns the canonical deterministic-CBOR encoding of O_-.
func (o RootOrigin) Encode() []byte { return canonicalcbor.Marshal(o.CanonicalFields()) }

// Identity returns H(CBOR(O_-)) — the 32-byte Unicity (SHA-256) identity of
// the root origin, used wherever the profile needs to name a root origin
// without carrying its whole body.
func (o RootOrigin) Identity() epochtrust.Hash32 { return sha256.Sum256(o.Encode()) }

// Validate rejects malformed field widths. Every present digest is exactly
// 32 bytes. At genesis (IR.Round == 0) IR.PreviousHash/IR.Hash carry the
// pinned genesis commitment (still 32 bytes, never null) and IR.BlockHash
// is null; otherwise IR.BlockHash is null iff the round is quiet
// (IR.Hash == IR.PreviousHash).
func (o RootOrigin) Validate() error {
	for name, h := range map[string][]byte{
		"UnicityTreeRoot": o.UnicityTreeRoot, "TRHash": o.TRHash, "ShardConfHash": o.ShardConfHash,
		"IR.PreviousHash": o.IR.PreviousHash, "IR.Hash": o.IR.Hash,
	} {
		if len(h) != 32 {
			return fmt.Errorf("evmroot: %s must be 32 bytes, got %d", name, len(h))
		}
	}
	quiet := string(o.IR.PreviousHash) == string(o.IR.Hash)
	switch {
	case o.IR.Round == 0:
		if len(o.IR.BlockHash) != 0 {
			return fmt.Errorf("evmroot: genesis IR must have a null block hash")
		}
	case quiet && len(o.IR.BlockHash) != 0:
		return fmt.Errorf("evmroot: quiet round (h == h') must have a null block hash")
	case !quiet && len(o.IR.BlockHash) != 32:
		return fmt.Errorf("evmroot: non-quiet round block hash must be 32 bytes, got %d", len(o.IR.BlockHash))
	}
	return nil
}

// ProfileVersionV2 is the configured-genesis-origin profile of F4f §4.
const ProfileVersionV2 uint64 = 2

// OriginClassV2 is derived from the authenticated input-record shape; it is never a peer assertion.
type OriginClassV2 uint8

const (
	OriginInvalidV2 OriginClassV2 = iota
	OriginBootstrapV2
	OriginFirstCertifiedV2
	OriginOrdinaryV2
)

func (c OriginClassV2) String() string {
	switch c {
	case OriginBootstrapV2:
		return "bootstrap"
	case OriginFirstCertifiedV2:
		return "first-certified"
	case OriginOrdinaryV2:
		return "ordinary"
	default:
		return "invalid"
	}
}

// RootOriginV2 retains the actual authenticated statement, including genuine nil state fields.
type RootOriginV2 struct {
	NetworkID       uint64
	RootRound       uint64
	RootEpoch       uint64
	ReferenceTime   uint64
	UnicityTreeRoot []byte
	InputVersion    uint64 // authenticated IR.Version; validated but not duplicated in the canonical D1 tuple
	IR              ShardInputRecord
	TRHash          []byte
	ShardConfHash   []byte
}

func nullableV2(b []byte) canonicalcbor.Item {
	if b == nil {
		return canonicalcbor.Null{}
	}
	return canonicalcbor.Bytes(b)
}
func (o RootOriginV2) CanonicalFields() canonicalcbor.Array {
	return canonicalcbor.Array{
		canonicalcbor.Uint(o.NetworkID), canonicalcbor.Uint(o.RootRound), canonicalcbor.Uint(o.RootEpoch), canonicalcbor.Uint(o.ReferenceTime), canonicalcbor.Bytes(o.UnicityTreeRoot),
		canonicalcbor.Array{canonicalcbor.Uint(o.IR.Round), canonicalcbor.Uint(o.IR.Epoch), nullableV2(o.IR.PreviousHash), nullableV2(o.IR.Hash), canonicalcbor.Uint(o.IR.Timestamp), nullableV2(o.IR.BlockHash)},
		canonicalcbor.Bytes(o.TRHash), canonicalcbor.Bytes(o.ShardConfHash),
	}
}
func (o RootOriginV2) Encode() []byte              { return canonicalcbor.Marshal(o.CanonicalFields()) }
func (o RootOriginV2) Identity() epochtrust.Hash32 { return sha256.Sum256(o.Encode()) }

func absentV2(b []byte) bool { return b == nil }
func wordV2(b []byte) bool   { return len(b) == 32 }

// Class validates the three exact F4f shapes and returns their derived class.
func (o RootOriginV2) Class() (OriginClassV2, error) {
	if o.InputVersion != 1 {
		return OriginInvalidV2, fmt.Errorf("evmroot: v2 requires authenticated input record version 1, got %d", o.InputVersion)
	}
	for n, h := range map[string][]byte{"UnicityTreeRoot": o.UnicityTreeRoot, "TRHash": o.TRHash, "ShardConfHash": o.ShardConfHash} {
		if len(h) != 32 {
			return OriginInvalidV2, fmt.Errorf("evmroot: v2 %s must be 32 bytes, got %d", n, len(h))
		}
	}
	// Allocated empty byte strings are not null in canonical CBOR and are never accepted as absence.
	for n, h := range map[string][]byte{"IR.PreviousHash": o.IR.PreviousHash, "IR.Hash": o.IR.Hash, "IR.BlockHash": o.IR.BlockHash} {
		if h != nil && len(h) == 0 {
			return OriginInvalidV2, fmt.Errorf("evmroot: v2 %s is empty bytes, not null", n)
		}
	}
	switch {
	case o.IR.Round == 0:
		if o.IR.Epoch != 0 || o.IR.Timestamp != 0 || !absentV2(o.IR.PreviousHash) || !absentV2(o.IR.Hash) || !absentV2(o.IR.BlockHash) {
			return OriginInvalidV2, fmt.Errorf("evmroot: v2 bootstrap must be round/epoch/time zero with null previous/state/block")
		}
		return OriginBootstrapV2, nil
	case absentV2(o.IR.PreviousHash):
		if !wordV2(o.IR.Hash) || !wordV2(o.IR.BlockHash) {
			return OriginInvalidV2, fmt.Errorf("evmroot: v2 first-certified origin needs null previous and 32-byte state/block")
		}
		return OriginFirstCertifiedV2, nil
	default:
		if !wordV2(o.IR.PreviousHash) || !wordV2(o.IR.Hash) {
			return OriginInvalidV2, fmt.Errorf("evmroot: v2 ordinary origin needs 32-byte previous/state")
		}
		quiet := bytes.Equal(o.IR.PreviousHash, o.IR.Hash)
		if quiet && !absentV2(o.IR.BlockHash) {
			return OriginInvalidV2, fmt.Errorf("evmroot: v2 quiet origin needs null block")
		}
		if !quiet && !wordV2(o.IR.BlockHash) {
			return OriginInvalidV2, fmt.Errorf("evmroot: v2 state-changing origin needs 32-byte block")
		}
		return OriginOrdinaryV2, nil
	}
}
func (o RootOriginV2) Validate() error { _, err := o.Class(); return err }

// CertifiedProjectionV2 is the four registry ABI words whose bootstrap representation differs from v1.
type CertifiedProjectionV2 struct {
	Round        uint64
	StateHash    epochtrust.Hash32
	HasBlockHash bool
	BlockHash    epochtrust.Hash32
}

func (o RootOriginV2) CertifiedProjection() (CertifiedProjectionV2, error) {
	c, err := o.Class()
	if err != nil {
		return CertifiedProjectionV2{}, err
	}
	if c == OriginBootstrapV2 {
		return CertifiedProjectionV2{}, nil
	}
	var p CertifiedProjectionV2
	p.Round = o.IR.Round
	copy(p.StateHash[:], o.IR.Hash)
	if o.IR.BlockHash != nil {
		p.HasBlockHash = true
		copy(p.BlockHash[:], o.IR.BlockHash)
	}
	return p, nil
}
