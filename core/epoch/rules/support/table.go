// Package support stores the rule-support commitments authenticated by the root control leaf.
package support

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"sort"

	epochrules "github.com/unicitynetwork/bft-core/core/epoch/rules"
	"github.com/unicitynetwork/bft-go-base/types"
)

const (
	RuleSupportDomain = "UNICITY_VR_RULE_SUPPORT"
	SupportMembers    = 16
	SupportRules      = epochrules.MaxActivations + epochrules.MaxGenesisActivations
)

var (
	ErrHandoff = errors.New("vrschema: invalid handoff message")
	ErrSupport = errors.New("vradmit: rule support")
)

// SupportCommitment is one rule-support commitment, signed by that binding's root key.
type SupportCommitment struct {
	_             struct{} `cbor:",toarray"`
	Network       uint64   `json:"network"`
	StakingID     []byte   `json:"stakingId"` // 32-byte big-endian VR id
	Generation    uint64   `json:"generation"`
	RootKeyHash   []byte   `json:"rootKeyHash"` // keccak256(rootKey), the member word
	BindingRef    []byte   `json:"bindingRef"`  // the registry binding ref of the signing member (root and EVM bindings and payee)
	RuleID        []byte   `json:"ruleId"`
	ReleaseDigest []byte   `json:"releaseDigest"`
	Sig           []byte   `json:"sig"`
}

// SignedBytes is CBOR(["UNICITY_VR_RULE_SUPPORT", 2, network, stakingID, generation, rootKeyHash, bindingRef, ruleId, releaseDigest]).
func (c SupportCommitment) SignedBytes() ([]byte, error) {
	for _, field := range [][]byte{c.StakingID, c.RootKeyHash, c.BindingRef, c.RuleID, c.ReleaseDigest} {
		if len(field) != 32 {
			return nil, fmt.Errorf("%w: commitment shape", ErrHandoff)
		}
	}
	return types.Cbor.Marshal([]any{RuleSupportDomain, uint64(2), c.Network, c.StakingID, c.Generation, c.RootKeyHash, c.BindingRef, c.RuleID, c.ReleaseDigest})
}

// Digest is SHA-256 of the commitment's full CBOR (signature included): the reference a Freeze carries for a committed table entry.
func (c SupportCommitment) Digest() ([32]byte, error) {
	b, err := types.Cbor.Marshal(c)
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(b), nil
}

// SupportTable is the committed support table: commitments strictly ascending by (stakingID, ruleId), one per pair.
type SupportTable struct {
	Entries []SupportCommitment
}

type tableWire struct {
	_       struct{} `cbor:",toarray"`
	Domain  string
	Version uint64
	Entries []SupportCommitment
}

const supportTableDomain = "UNICITY_VR_SUPPORT_TABLE"

func less(a, b SupportCommitment) int {
	if k := bytes.Compare(a.StakingID, b.StakingID); k != 0 {
		return k
	}
	return bytes.Compare(a.RuleID, b.RuleID)
}

func (t SupportTable) check() error {
	members := 0
	for i, e := range t.Entries {
		if _, err := e.SignedBytes(); err != nil || len(e.Sig) != 65 {
			return fmt.Errorf("%w: table entry %d", ErrSupport, i)
		}
		if i > 0 && less(t.Entries[i-1], e) >= 0 {
			return fmt.Errorf("%w: table not strictly ascending", ErrSupport)
		}
		if i == 0 || !bytes.Equal(t.Entries[i-1].StakingID, e.StakingID) {
			members++
		}
	}
	rules := map[string]bool{}
	for _, e := range t.Entries {
		rules[string(e.RuleID)] = true
	}
	if members > SupportMembers || len(rules) > SupportRules {
		return fmt.Errorf("%w: table exceeds %d members x %d rules", ErrSupport, SupportMembers, SupportRules)
	}
	return nil
}

// Encode is the canonical CBOR of the table.
func (t SupportTable) Encode() ([]byte, error) {
	if err := t.check(); err != nil {
		return nil, err
	}
	es := t.Entries
	if es == nil {
		es = []SupportCommitment{}
	}
	return types.Cbor.Marshal(tableWire{Domain: supportTableDomain, Version: 1, Entries: es})
}

// DecodeSupportTable accepts exactly the canonical encoding.
func DecodeSupportTable(b []byte) (SupportTable, error) {
	var w tableWire
	if err := types.Cbor.Unmarshal(b, &w); err != nil || w.Domain != supportTableDomain || w.Version != 1 {
		return SupportTable{}, fmt.Errorf("%w: table encoding", ErrSupport)
	}
	t := SupportTable{Entries: w.Entries}
	again, err := t.Encode()
	if err != nil || !bytes.Equal(again, b) {
		return SupportTable{}, fmt.Errorf("%w: table not canonical", ErrSupport)
	}
	return t, nil
}

// Find returns the committed commitment whose digest is ref.
func (t SupportTable) Find(ref []byte) (SupportCommitment, bool) {
	for _, e := range t.Entries {
		if d, err := e.Digest(); err == nil && bytes.Equal(d[:], ref) {
			return e, true
		}
	}
	return SupportCommitment{}, false
}

// Add inserts verified commitments, each replacing the pair's earlier entry, and refuses a result over the table bound. The caller has
// verified each commitment against its binding (VerifyCommitment).
func (t SupportTable) Add(cs ...SupportCommitment) (SupportTable, error) {
	out := append([]SupportCommitment(nil), t.Entries...)
	for _, c := range cs {
		i := sort.Search(len(out), func(i int) bool { return less(out[i], c) >= 0 })
		if i < len(out) && less(out[i], c) == 0 {
			out[i] = c
			continue
		}
		out = append(out, SupportCommitment{})
		copy(out[i+1:], out[i:])
		out[i] = c
	}
	n := SupportTable{Entries: out}
	return n, n.check()
}
