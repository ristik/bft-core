package trust

import (
	"errors"
	"fmt"

	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
	"github.com/unicitynetwork/bft-go-base/types"
)

// EVMPartitionTypeID identifies the designated EVM partition type.
const EVMPartitionTypeID types.PartitionTypeID = 8

const (
	// MaxValidators is the native admission ceiling for a successor validator set.
	MaxValidators = 256
	// KeyLen is the width of a compressed secp256k1 public key.
	KeyLen = 33
)

var (
	ErrValidators      = errors.New("evmassign: invalid validator set")
	ErrCoupling        = errors.New("evmassign: root entities and EVM participants are not a coupled set")
	ErrStandingConsent = errors.New("evmassign: revision 4 committee changes require genesis-pinned VR standing consent")
)

// Binding couples one successor root entity to its delegated EVM participant. The two keys are distinct credentials; the
// weights are equal (the EVM set mirrors the root's).
type Binding struct {
	_          struct{} `cbor:",toarray"`
	RootNodeID string   `json:"rootNodeId"`
	EVMNodeID  string   `json:"evmNodeId"`
}

// ValidateSet checks the successor validator set: strictly ordered unique node
// identities, unique valid 33-byte keys, unit weights, bounded size.
func ValidateSet(validators []*types.NodeInfo) error {
	if len(validators) == 0 || len(validators) > MaxValidators {
		return fmt.Errorf("%w: %d validators", ErrValidators, len(validators))
	}
	keys := make(map[string]struct{}, len(validators))
	for i, v := range validators {
		if v == nil || v.NodeID == "" || v.Stake != 1 || len(v.SigKey) != KeyLen {
			return fmt.Errorf("%w: validator %d", ErrValidators, i)
		}
		if _, err := abcrypto.NewVerifierSecp256k1(v.SigKey); err != nil {
			return fmt.Errorf("%w: validator %q key: %v", ErrValidators, v.NodeID, err)
		}
		if i > 0 && validators[i-1].NodeID >= v.NodeID {
			return fmt.Errorf("%w: validators are not strictly ordered by node identity", ErrValidators)
		}
		if _, dup := keys[string(v.SigKey)]; dup {
			return fmt.Errorf("%w: key shared by two validators", ErrValidators)
		}
		keys[string(v.SigKey)] = struct{}{}
	}
	return nil
}

// Rules is the validator weight rule set a successor EVM assignment is checked under. The zero choice, UnitRules, is the legacy
// unit-weight world; a coupled Q3 activation passes the weighted rules (weightvalidation.EVMRules), which use the committed weighted profile instead. Aggregator replacements always use UnitRules.
type Rules interface {
	// PDR is the validity of the whole partition description, its validator set included.
	PDR(*types.PartitionDescriptionRecord) error
	// Set is the validity of the validator set alone: bounded size, strict order, valid unique keys and the weight rule.
	Set([]*types.NodeInfo) error
}

type unitRules struct{}

func (unitRules) PDR(p *types.PartitionDescriptionRecord) error { return p.IsValid() }
func (unitRules) Set(v []*types.NodeInfo) error                 { return ValidateSet(v) }

// UnitRules is the unit-weight rule set.
var UnitRules Rules = unitRules{}

// ValidatorCount returns zero for an absent partition description.
func ValidatorCount(p *types.PartitionDescriptionRecord) int {
	if p == nil {
		return 0
	}
	return len(p.Validators)
}

// ValidateCoupling checks that the successor root members and the successor EVM validators are one coupled set: the
// bindings are a bijection between them (sorted, unique, no unknown or missing id), each pair has equal weight, and a
// signing key is shared across roles: no root key is any entity's EVM key (global distinctness, co-hosted processes must not
// share private keys).
func ValidateCoupling(root []RootMember, succ *types.PartitionDescriptionRecord, bindings []Binding) error {
	if succ == nil || len(root) == 0 || len(bindings) != len(root) || len(succ.Validators) != len(root) {
		return fmt.Errorf("%w: %d root members, %d EVM validators, %d bindings", ErrCoupling, len(root), ValidatorCount(succ), len(bindings))
	}
	byRoot := make(map[string]RootMember, len(root))
	for _, m := range root {
		byRoot[m.NodeID] = m
	}
	byEVM := make(map[string]*types.NodeInfo, len(succ.Validators))
	for _, v := range succ.Validators {
		byEVM[v.NodeID] = v
	}
	seenRoot, seenEVM := map[string]bool{}, map[string]bool{}
	for i, b := range bindings {
		if i > 0 && bindings[i-1].RootNodeID >= b.RootNodeID {
			return fmt.Errorf("%w: bindings are not sorted by unique root node id", ErrCoupling)
		}
		m, okR := byRoot[b.RootNodeID]
		v, okE := byEVM[b.EVMNodeID]
		if !okR || !okE || seenRoot[b.RootNodeID] || seenEVM[b.EVMNodeID] {
			return fmt.Errorf("%w: binding %q -> %q is not a one-to-one pair of a root member and an EVM validator", ErrCoupling, b.RootNodeID, b.EVMNodeID)
		}
		seenRoot[b.RootNodeID], seenEVM[b.EVMNodeID] = true, true
		if m.Weight != v.Stake {
			return fmt.Errorf("%w: %q has root weight %d but EVM weight %d", ErrCoupling, b.RootNodeID, m.Weight, v.Stake)
		}
	}
	// Keys are distinct across roles, not only within a bound pair: no root key is any entity's EVM key (a root key signing
	// as another entity's EVM participant would defeat the delegation), and no EVM key is a root key.
	rootKeys := make(map[string]string, len(root))
	for _, m := range root {
		rootKeys[string(m.Key)] = m.NodeID
	}
	for _, v := range succ.Validators {
		if owner, shared := rootKeys[string(v.SigKey)]; shared {
			return fmt.Errorf("%w: EVM validator %q uses the signing key of root entity %q", ErrCoupling, v.NodeID, owner)
		}
	}
	return nil
}
