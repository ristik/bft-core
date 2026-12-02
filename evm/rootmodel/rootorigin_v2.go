package evmroot

import (
	"crypto/sha256"
	"errors"
	"fmt"

	canonicalcbor "github.com/unicitynetwork/bft-core/core/encoding/canonicalcbor"
	observation "github.com/unicitynetwork/bft-core/core/epoch/observation"
	epochtrust "github.com/unicitynetwork/bft-core/core/epoch/trust"
)

var ErrB1UpdateHash = errors.New("evmroot: B1 update hash must be 32 bytes")

// ErrRootRecordsHash reports a root input whose rootRecordsHash is missing next to a B1 update hash, present without one, or not 32 bytes.
var ErrRootRecordsHash = errors.New("evmroot: rootRecordsHash must be 32 bytes and accompany the B1 update hash")

// RootInputV2 is the configured-origin v2 tuple. It deliberately does not share v1 validation.
type RootInputV2 struct {
	Version, NetworkID, PartitionID        uint64
	ShardID                                []byte
	Round, CertifiedEpoch, AuthorizedEpoch uint64
	ParentHash                             []byte
	Origin                                 observation.RootOriginV2
	TE                                     observation.TechnicalRecord
	Transitions                            [][]byte
	B1UpdateHash                           []byte
	// RootRecordsHash is SHA-256 of the canonical root-record import companion (rootrecords.Import), the thirteenth field of the fresh
	// profile. Both hashes are mandatory together: the fresh tuple has 13 fields, a legacy one 11, and nothing in between.
	RootRecordsHash []byte
}

func (ri RootInputV2) canonicalBody() canonicalcbor.Array {
	te := canonicalcbor.Array{canonicalcbor.Uint(ri.TE.Round), canonicalcbor.Uint(ri.TE.Epoch), canonicalcbor.Text(ri.TE.Leader), canonicalcbor.Bytes(ri.TE.StatHash), canonicalcbor.Bytes(ri.TE.FeeHash)}
	d := make(canonicalcbor.Array, len(ri.Transitions))
	for i, b := range ri.Transitions {
		d[i] = canonicalcbor.Bytes(b)
	}
	body := canonicalcbor.Array{canonicalcbor.Uint(ri.Version), canonicalcbor.Uint(ri.NetworkID), canonicalcbor.Uint(ri.PartitionID), canonicalcbor.Bytes(ri.ShardID), canonicalcbor.Uint(ri.Round), canonicalcbor.Uint(ri.CertifiedEpoch), canonicalcbor.Uint(ri.AuthorizedEpoch), canonicalcbor.Bytes(ri.ParentHash), ri.Origin.CanonicalFields(), te, d}
	if ri.B1UpdateHash != nil {
		body = append(body, canonicalcbor.Bytes(ri.B1UpdateHash))
	}
	if ri.RootRecordsHash != nil {
		body = append(body, canonicalcbor.Bytes(ri.RootRecordsHash))
	}
	return body
}
func (ri RootInputV2) Encode() []byte               { return canonicalcbor.Marshal(ri.canonicalBody()) }
func (ri RootInputV2) ExtraData() epochtrust.Hash32 { return sha256.Sum256(ri.Encode()) }
func (ri RootInputV2) Validate() error {
	if ri.B1UpdateHash != nil && len(ri.B1UpdateHash) != 32 {
		return ErrB1UpdateHash
	}
	if (ri.B1UpdateHash == nil) != (ri.RootRecordsHash == nil) || (ri.RootRecordsHash != nil && len(ri.RootRecordsHash) != 32) {
		return ErrRootRecordsHash
	}
	if ri.Version != observation.ProfileVersionV2 {
		return fmt.Errorf("evmroot: v2 rootInput version %d", ri.Version)
	}
	if ri.Round == 0 || ri.TE.Round != ri.Round {
		return fmt.Errorf("evmroot: v2 executable authorized round must be positive and equal TE round")
	}
	// Shard epochs are authenticated values, not constants. The certified epoch is the
	// certified input record's, the authorized epoch the technical record's. Ordinary
	// execution runs where they agree; the authorized epoch is ahead of the certified
	// one only while an assignment acknowledgement is pending, and then exactly one
	// transition must carry it. The bootstrap origin's epoch-zero rule is Class's.
	if ri.CertifiedEpoch != ri.Origin.IR.Epoch || ri.AuthorizedEpoch != ri.TE.Epoch {
		return fmt.Errorf("evmroot: v2 root input epochs differ from the certified origin and technical record")
	}
	if ri.AuthorizedEpoch < ri.CertifiedEpoch {
		return fmt.Errorf("evmroot: v2 authorized shard epoch %d is behind certified epoch %d", ri.AuthorizedEpoch, ri.CertifiedEpoch)
	}
	if ri.AuthorizedEpoch != ri.CertifiedEpoch && len(ri.Transitions) == 0 {
		return fmt.Errorf("evmroot: v2 authorized shard epoch %d is ahead of certified epoch %d without an acknowledgement transition", ri.AuthorizedEpoch, ri.CertifiedEpoch)
	}
	if len(ri.ParentHash) != 32 {
		return fmt.Errorf("evmroot: v2 parent hash must be 32 bytes, got %d", len(ri.ParentHash))
	}
	if err := ri.Origin.Validate(); err != nil {
		return err
	}
	if len(ri.Transitions) > 1 {
		return fmt.Errorf("evmroot: v2 supports at most one epoch transition")
	}
	for i, b := range ri.Transitions {
		if len(b) == 0 || len(b) > 16*1024 {
			return fmt.Errorf("evmroot: v2 transition D[%d] has invalid length", i)
		}
	}
	return nil
}
