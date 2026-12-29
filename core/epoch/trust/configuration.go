package trust

import (
	"bytes"
	"crypto"
	"errors"
	"math"
	"sort"

	"github.com/unicitynetwork/bft-go-base/types"
)

var (
	ErrAssignment = errors.New("evmassign: invalid successor assignment")
	ErrEpoch      = errors.New("evmassign: invalid assignment epoch")
)

// CouplingParam is the EVM shard configuration parameter that makes validator-set changes always coupled: with
// validator_coupling=true no handoff may change the root committee without the matching delegated EVM assignment. It is part of
// the committed (hashed) configuration, so every root validator evaluates the same rule, and it survives assignment changes.
const CouplingParam = "validator_coupling"

// CouplingRequired reports whether the installed EVM configuration demands coupled committee changes.
func CouplingRequired(pdr *types.PartitionDescriptionRecord) bool {
	return pdr != nil && pdr.PartitionParams[CouplingParam] == "true"
}

// CanonicalPDR uses the representation that survives a JSON round trip.
// CBOR distinguishes nil from empty maps and byte strings. Copy only the
// records that need changing, leaving the caller's configuration intact.
func CanonicalPDR(pdr *types.PartitionDescriptionRecord) *types.PartitionDescriptionRecord {
	if pdr == nil {
		return nil
	}
	emptyBytes := func(b []byte) bool { return b != nil && len(b) == 0 }
	bill := pdr.FeeCreditBill
	emptyBillField := bill != nil && (emptyBytes(bill.UnitID) || emptyBytes(bill.OwnerPredicate))
	emptyParams := pdr.PartitionParams != nil && len(pdr.PartitionParams) == 0
	if !emptyParams && !emptyBytes(pdr.SummaryTrustBase) && !emptyBillField {
		return pdr
	}
	c := *pdr
	if len(c.PartitionParams) == 0 {
		c.PartitionParams = nil
	}
	if len(c.SummaryTrustBase) == 0 {
		c.SummaryTrustBase = nil
	}
	if emptyBillField {
		b := *bill
		if len(b.UnitID) == 0 {
			b.UnitID = nil
		}
		if len(b.OwnerPredicate) == 0 {
			b.OwnerPredicate = nil
		}
		c.FeeCreditBill = &b
	}
	return &c
}

// ConfigHash commits to every non-membership setting of the shard
// configuration, including the immutable seal_registry_genesis section. It
// ignores exactly the validator list, the shard epoch and the activation round.
func ConfigHash(pdr *types.PartitionDescriptionRecord) ([32]byte, error) {
	if pdr == nil {
		return [32]byte{}, ErrAssignment
	}
	c := *CanonicalPDR(pdr)
	c.Validators, c.Epoch, c.EpochStart = nil, 0, 0
	h, err := c.Hash(crypto.SHA256)
	if err != nil || len(h) != 32 {
		return [32]byte{}, ErrAssignment
	}
	var out [32]byte
	copy(out[:], h)
	return out, nil
}

// PDRHash is the full configuration hash a certificate commits to.
func PDRHash(pdr *types.PartitionDescriptionRecord) ([32]byte, error) {
	var out [32]byte
	if pdr == nil {
		return out, ErrAssignment
	}
	h, err := CanonicalPDR(pdr).Hash(crypto.SHA256)
	if err != nil || len(h) != 32 {
		return out, ErrAssignment
	}
	copy(out[:], h)
	return out, nil
}

// NewSuccessor builds the canonical successor of current: every setting is
// copied, the epoch advances by one, the validators are replaced and sorted.
// EpochStart is zero until the committed activation boundary is known.
func NewSuccessor(current *types.PartitionDescriptionRecord, validators []*types.NodeInfo) (*types.PartitionDescriptionRecord, error) {
	if current == nil || current.Epoch == math.MaxUint64 {
		return nil, ErrEpoch
	}
	raw, err := types.Cbor.Marshal(CanonicalPDR(current))
	if err != nil {
		return nil, err
	}
	var next types.PartitionDescriptionRecord
	if err := types.Cbor.Unmarshal(raw, &next); err != nil {
		return nil, err
	}
	next.Epoch, next.EpochStart = current.Epoch+1, 0
	next.Validators = make([]*types.NodeInfo, 0, len(validators))
	for _, v := range validators {
		if v == nil {
			return nil, ErrValidators
		}
		next.Validators = append(next.Validators, &types.NodeInfo{NodeID: v.NodeID, SigKey: bytes.Clone(v.SigKey), Stake: v.Stake})
	}
	sort.Slice(next.Validators, func(i, j int) bool { return next.Validators[i].NodeID < next.Validators[j].NodeID })
	return &next, nil
}

// Activate returns the configuration the root installs at the committed
// activation boundary: the assignment with EpochStart set to that round.
func Activate(succ *types.PartitionDescriptionRecord, activation uint64) (*types.PartitionDescriptionRecord, error) {
	if succ == nil || succ.EpochStart != 0 || activation == 0 {
		return nil, ErrAssignment
	}
	raw, err := types.Cbor.Marshal(CanonicalPDR(succ))
	if err != nil {
		return nil, err
	}
	var out types.PartitionDescriptionRecord
	if err := types.Cbor.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	out.EpochStart = activation
	return &out, nil
}
