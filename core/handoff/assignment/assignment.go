// Package assignment defines the H3 successor EVM assignment carried by a root
// handoff candidate: the canonical assignment, proof of possession (PoP) for
// every successor signing key, and the candidate byte sequence that the root
// endorsement binds through D4CandidateContextHash.
//
// Hash order is assignment hash -> PoPs -> candidate digest -> change-record
// hash. No preimage contains its enclosing BodyID, FrozenID or a regenerated
// genesis identity. Design: docs/design/h3-evm-assignment.md.
package assignment

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"math"

	dcrecdsa "github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	epochtrust "github.com/unicitynetwork/bft-core/core/epoch/trust"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
	"github.com/unicitynetwork/bft-go-base/types"
	"github.com/unicitynetwork/bft-go-base/types/hex"
)

var (
	ErrConfig = errors.New("evmassign: non-membership configuration changed")

	ErrPoP       = errors.New("evmassign: invalid proof of possession")
	ErrCandidate = errors.New("evmassign: invalid candidate")
	// ErrMemberCeiling refuses a committee that the registry of a coupled chain cannot import.
	ErrMemberCeiling = errors.New("the committee is above the registry's member ceiling")
	// ErrEVMOnly refuses an EVM validator-set change while the root committee is unchanged. A configuration-only boundary
	// that keeps both halves identical stays valid, and so does a successor that only replaces the EVM bindings of retained root
	// members (RebindingOnly, #1286).
	ErrEVMOnly = errors.New("evmassign: EVM-only validator change is unsupported; root and EVM change together")
)

// SameCommittee reports whether two root committees are the same set (ids, keys, weights), whatever order they are listed in.
func SameCommittee(a, b []epochtrust.RootMember) bool { return sameCommittee(a, b) }

const (
	// B1MaxValidators is the member ceiling of the B1 registry entry (b1state.MaxMembers; keep, it prices gas). The registry could not import a
	// larger committee, so VerifyInstalledWith refuses one on a chain that requires coupling, which every chain with the registry does; other
	// chains have only the native bound.
	B1MaxValidators  = 16
	assignmentDomain = "UNICITY_H3_EVM_ASSIGNMENT"
	popDomain        = "UNICITY_H3_EVM_ASSIGNMENT_POP"
	// PoPDomain is the domain tag of the possession message. Signers that refuse generic signing (the signing authority) require
	// a request to name it before they sign exactly this message for their own key.
	PoPDomain = popDomain
)

func hashCBOR(v ...any) ([32]byte, error) {
	b, err := types.Cbor.Marshal(v)
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(b), nil
}

// ValidateAssignment checks what depends on the successor alone: a valid PDR
// with no activation round and a well-formed unit-weight validator set.
func ValidateAssignment(succ *types.PartitionDescriptionRecord) error {
	return ValidateAssignmentWith(epochtrust.UnitRules, succ)
}

// ValidateAssignmentWith is ValidateAssignment under the rules r.
func ValidateAssignmentWith(r epochtrust.Rules, succ *types.PartitionDescriptionRecord) error {
	if succ == nil {
		return epochtrust.ErrAssignment
	}
	if err := r.PDR(succ); err != nil {
		return fmt.Errorf("%w: %w", epochtrust.ErrAssignment, err)
	}
	if succ.EpochStart != 0 {
		return fmt.Errorf("%w: activation round is set before commit", epochtrust.ErrEpoch)
	}
	return r.Set(succ.Validators)
}

// ValidateSuccessor checks succ against the currently installed configuration:
// identical in every non-membership setting, epoch+1, EpochStart unset.
func ValidateSuccessor(current, succ *types.PartitionDescriptionRecord) error {
	return ValidateSuccessorWith(epochtrust.UnitRules, current, succ)
}

// ValidateSuccessorWith is ValidateSuccessor under the rules r.
func ValidateSuccessorWith(r epochtrust.Rules, current, succ *types.PartitionDescriptionRecord) error {
	if current == nil || succ == nil {
		return epochtrust.ErrAssignment
	}
	if err := r.PDR(succ); err != nil {
		return fmt.Errorf("%w: %w", epochtrust.ErrAssignment, err)
	}
	if current.Epoch == math.MaxUint64 || succ.Epoch != current.Epoch+1 || succ.EpochStart != 0 {
		return epochtrust.ErrEpoch
	}
	a, err := epochtrust.ConfigHash(current)
	if err != nil {
		return err
	}
	b, err := epochtrust.ConfigHash(succ)
	if err != nil || a != b {
		return ErrConfig
	}
	return r.Set(succ.Validators)
}

// AssignmentHash binds network/partition/shard, the new shard epoch, the sorted
// validator identities with keys and unit weights, and the non-membership
// configuration hash. PoPs are outside it, avoiding a cycle.
//
// identities is the IdentitiesDigest of the frozen identity records (operator payees included); an aggregator replacement has no
// identity records and passes the zero digest.
func AssignmentHash(succ *types.PartitionDescriptionRecord, identities [32]byte) ([32]byte, error) {
	if succ == nil {
		return [32]byte{}, epochtrust.ErrAssignment
	}
	cfg, err := epochtrust.ConfigHash(succ)
	if err != nil {
		return [32]byte{}, err
	}
	set := make([]any, 0, len(succ.Validators))
	for _, v := range succ.Validators {
		set = append(set, []any{v.NodeID, []byte(v.SigKey), v.Stake})
	}
	return hashCBOR(assignmentDomain, uint64(1), uint64(succ.NetworkID), uint64(succ.PartitionID),
		succ.ShardID.Bytes(), succ.Epoch, set, cfg[:], identities[:])
}

// PoPContext is everything a possession signature is bound to besides the
// assignment itself: the root predecessor and the attempt. The frozen EVM parent is deliberately NOT part of it: the root binds the
// parent at the Prepare record, after possession proofs are collected, and the Freeze record's FrozenID commits to it.
type PoPContext struct {
	Network     uint64
	Predecessor [32]byte
	Attempt     uint64
	// Identities is the IdentitiesDigest of the successor's identity records; the possession message signs it through the assignment
	// hash. Zero for an aggregator replacement.
	Identities [32]byte
}

// PoPMessage is the domain-separated canonical message signed by one successor key.
func PoPMessage(c PoPContext, succ *types.PartitionDescriptionRecord, nodeID string) ([]byte, error) {
	h, err := AssignmentHash(succ, c.Identities)
	if err != nil {
		return nil, err
	}
	return types.Cbor.Marshal([]any{popDomain, uint64(1), c.Network, uint64(succ.PartitionID), succ.ShardID.Bytes(),
		h[:], c.Predecessor[:], c.Attempt, nodeID})
}

// PoP is the possession evidence for one successor validator.
type PoP struct {
	_         struct{}  `cbor:",toarray"`
	NodeID    string    `json:"nodeId"`
	Key       hex.Bytes `json:"key"`
	Signature hex.Bytes `json:"signature"`
}

// Proposal is the operator's input for an EVM-only rotation: the successor
// validators and one possession proof per successor key. Local configuration
// confers no authority; every field is re-verified by each endorser and again
// at block admission.
type Proposal struct {
	Validators []*types.NodeInfo `json:"validators"`
	PoPs       []PoP             `json:"pops"`
	// Supersede asks to replace the installed assignment, which has no
	// certified acknowledgement, on the same frozen parent.
	Supersede bool `json:"supersede,omitempty"`
	// Bindings couple each successor root member to its delegated EVM validator (same weight, distinct keys).
	Bindings []epochtrust.Binding `json:"bindings"`
	// Changes are aggregator validator (node-key) replacements committed in the same handoff; each is a ReplaceShardValidators.
	Changes []Change `json:"changes,omitempty"`
	// Kind selects KindPrimary (the default zero value is read as primary) or KindRecovery. A recovery is derived from the committed
	// primary (DeriveRecovery) and takes no validators, bindings or proofs from the operator.
	Kind uint64 `json:"kind,omitempty"`
	// Identities and Authorization are the primary's frozen identity records and recovery authorization.
	Identities    []Identity     `json:"identities,omitempty"`
	Authorization *Authorization `json:"authorization,omitempty"`
	// EVMPoPs are the members' possession proofs for the EVM-side publication (PoPDigest, signed by each member's EVM key), collected by
	// the relayer. They travel with the plan so whichever root leads the Freeze can join them to the storage-proof witness; a chain that
	// judges primary candidates requires them for a primary and refuses them for anything else.
	EVMPoPs []EVMPoP `json:"evmPops,omitempty"`
}

// SignPoP signs the possession message with the successor key itself.
func SignPoP(signer abcrypto.Signer, c PoPContext, succ *types.PartitionDescriptionRecord, nodeID string) (PoP, error) {
	v, err := signer.Verifier()
	if err != nil {
		return PoP{}, err
	}
	key, err := v.MarshalPublicKey()
	if err != nil {
		return PoP{}, err
	}
	msg, err := PoPMessage(c, succ, nodeID)
	if err != nil {
		return PoP{}, err
	}
	sig, err := signer.SignBytes(msg)
	if err != nil {
		return PoP{}, err
	}
	return PoP{NodeID: nodeID, Key: key, Signature: sig}, nil
}

// VerifyPoPs requires exactly one valid possession proof per successor
// validator, in validator order, by the validator's own key. Retained keys are
// not exempt.
func VerifyPoPs(c PoPContext, succ *types.PartitionDescriptionRecord, pops []PoP) error {
	if succ == nil || len(pops) != len(succ.Validators) {
		return fmt.Errorf("%w: %d proofs for %d validators", ErrPoP, len(pops), epochtrust.ValidatorCount(succ))
	}
	for i, v := range succ.Validators {
		p := pops[i]
		if p.NodeID != v.NodeID || !bytes.Equal(p.Key, v.SigKey) || len(p.Signature) != 65 {
			return fmt.Errorf("%w: proof %d does not name validator %q", ErrPoP, i, v.NodeID)
		}
		ver, err := abcrypto.NewVerifierSecp256k1(v.SigKey)
		if err != nil {
			return fmt.Errorf("%w: validator %q key", ErrPoP, v.NodeID)
		}
		msg, err := PoPMessage(c, succ, v.NodeID)
		if err != nil {
			return err
		}
		if err := ver.VerifyBytes(p.Signature, msg); err != nil {
			return fmt.Errorf("%w: validator %q: %v", ErrPoP, v.NodeID, err)
		}
		// The recovery byte is ignored by verification; require it to recover the
		// key so a signature has exactly one accepted encoding.
		digest := sha256.Sum256(msg)
		if p.Signature[64] >= recoveryIDLimit {
			return fmt.Errorf("%w: validator %q: non-canonical recovery byte", ErrPoP, v.NodeID)
		}
		var compact [65]byte
		compact[0] = p.Signature[64] + 27
		copy(compact[1:], p.Signature[:64])
		pub, _, err := dcrecdsa.RecoverCompact(compact[:], digest[:])
		if err != nil || !bytes.Equal(pub.SerializeCompressed(), v.SigKey) {
			return fmt.Errorf("%w: validator %q: non-canonical recovery byte", ErrPoP, v.NodeID)
		}
	}
	return nil
}
