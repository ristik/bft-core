package support

import (
	"bytes"
	"errors"
	"fmt"

	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	epochrules "github.com/unicitynetwork/bft-core/core/epoch/rules"
	"github.com/unicitynetwork/bft-core/core/handoff/assignment"
	"github.com/unicitynetwork/bft-core/core/handoff/possession"
	possign "github.com/unicitynetwork/bft-core/core/signingauthority/possession"
)

func keccak256(data []byte) []byte {
	digest := vrword.Keccak(data)
	return digest[:]
}

// BindingRef is the validator registry's binding reference of this identity, VRShared._ref:
// keccak256(abi.encode(rootNodeWord, rootKeyHash, evmNodeWord, evmKeyHash, payee)), the payee left-padded to 32 bytes. It changes
// whenever any part of the binding does, an EVM-key-only rotation included, while the staking id and generation stay.
func BindingRef(i assignment.Identity) [32]byte {
	rw, _ := possign.NodeIDWord(i.RootNodeID)
	buf := append([]byte(nil), rw[:]...)
	buf = append(buf, keccak256(i.RootKey)...)
	ew, _ := possign.NodeIDWord(i.EVMNodeID)
	buf = append(buf, ew[:]...)
	buf = append(buf, keccak256(i.EVMKey)...)
	buf = append(buf, make([]byte, 32-len(i.OperatorPayee))...)
	buf = append(buf, i.OperatorPayee...)
	return vrword.Keccak(buf)
}

// BindsTo reports whether c names exactly m's binding: the staking id and generation are m's, rootKeyHash is keccak256(m.RootKey), and
// bindingRef is m's registry binding ref (root and EVM node ids and keys and payee), so a commitment made under an earlier binding of
// the same identity (for example before an EVM-key-only rotation) never counts for the current one.
func BindsTo(c SupportCommitment, m assignment.Identity) bool {
	ref := BindingRef(m)
	return bytes.Equal(c.StakingID, m.StakingID) && c.Generation == m.Generation && bytes.Equal(c.RootKeyHash, keccak256(m.RootKey)) &&
		bytes.Equal(c.BindingRef, ref[:])
}

// VerifyCommitment checks that c is m's exact binding's commitment (BindsTo), and that the signature verifies by m.RootKey over the
// commitment's signed bytes.
func VerifyCommitment(c SupportCommitment, m assignment.Identity) error {
	if !BindsTo(c, m) {
		return fmt.Errorf("%w: commitment is not by the current binding of %x", ErrSupport, m.StakingID)
	}
	msg, err := c.SignedBytes()
	if err != nil {
		return errors.Join(ErrSupport, err)
	}
	if len(c.Sig) != 65 {
		return fmt.Errorf("%w: signature length", ErrSupport)
	}
	if err := possession.VerifySignature(m.RootKey, c.Sig, msg); err != nil {
		return errors.Join(ErrSupport, err)
	}
	return nil
}

// PruneSupport drops the entries of every binding outside keep: the acknowledged committee and any pending K (design section 7.3). An entry of a
// kept staking id whose generation, key or binding ref is no longer that binding's is dropped too, because it can never count again.
func PruneSupport(t SupportTable, keep []assignment.Identity) SupportTable {
	var out []SupportCommitment
	for _, e := range t.Entries {
		for _, m := range keep {
			if BindsTo(e, m) {
				out = append(out, e)
				break
			}
		}
	}
	return SupportTable{Entries: out}
}

// ApplyRuleSupport is control op 4: 1 to 64 commitments (strictly ascending by (stakingID, ruleId), checked by the codec), each by the
// exact current binding of a member of the acknowledged committee or of a pending K, on the root network, for a rule of the committed
// schedule. They enter the table.
func ApplyRuleSupport(t SupportTable, network uint64, cs []SupportCommitment, members []assignment.Identity, schedule []epochrules.Activation) (SupportTable, error) {
	if len(cs) == 0 || len(cs) > epochrules.MaxActivations {
		return t, fmt.Errorf("%w: %d commitments", ErrSupport, len(cs))
	}
	eff := epochrules.Effective(schedule)
	for i, c := range cs {
		if c.Network != network {
			return t, fmt.Errorf("%w: commitment %d names network %d", ErrSupport, i, c.Network)
		}
		if _, ok := eff[vrword.Word(c.RuleID)]; !ok {
			return t, fmt.Errorf("%w: commitment %d names no scheduled rule", ErrSupport, i)
		}
		m, ok := MemberByID(members, c.StakingID)
		if !ok {
			return t, fmt.Errorf("%w: commitment %d is not by a committee binding", ErrSupport, i)
		}
		if err := VerifyCommitment(c, m); err != nil {
			return t, fmt.Errorf("commitment %d: %w", i, err)
		}
	}
	return t.Add(cs...)
}

func MemberByID(ms []assignment.Identity, id []byte) (assignment.Identity, bool) {
	for _, m := range ms {
		if bytes.Equal(m.StakingID, id) {
			return m, true
		}
	}
	return assignment.Identity{}, false
}
