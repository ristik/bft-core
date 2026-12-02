package vradmit

import (
	"bytes"
	"errors"
	"fmt"
	"github.com/unicitynetwork/bft-core/evm/assignment"
	"sort"

	ethcrypto "github.com/ethereum/go-ethereum/crypto"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	epochrules "github.com/unicitynetwork/bft-core/core/epoch/rules"
	rulesupport "github.com/unicitynetwork/bft-core/core/epoch/rules/support"
	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	possession "github.com/unicitynetwork/bft-core/core/handoff/possession"
	"github.com/unicitynetwork/bft-core/evm/registry/schema"
)

// Rule support (design section 7.3, schema section 10.4). A commitment is signed by one binding's root key; it counts only for that exact
// binding (stakingID, generation, rootKeyHash, bindingRef), so a binding replacement invalidates it. The committed table is part of the control
// state digest and holds at most 16 members x 64 rules.

var (
	// ErrSupport reports a commitment that is malformed, by another key or for another binding, or a support gate that does not hold.

	// ErrSupportWait reports a gate that does not hold yet: no Prepare is ordered and the incumbents continue (never a fault).
	ErrSupportWait = fmt.Errorf("%w: support is not sufficient yet", rulesupport.ErrSupport)
)

// BindsTo reports whether c names exactly m's binding: the staking id and generation are m's, rootKeyHash is keccak256(m.RootKey), and
// bindingRef is m's registry binding ref (root and EVM node ids and keys and payee), so a commitment made under an earlier binding of
// the same identity (for example before an EVM-key-only rotation) never counts for the current one.
func BindsTo(c rulesupport.SupportCommitment, m assignment.Identity) bool {
	ref := evmassign.BindingRef(m)
	return bytes.Equal(c.StakingID, m.StakingID) && c.Generation == m.Generation && bytes.Equal(c.RootKeyHash, ethcrypto.Keccak256(m.RootKey)) &&
		bytes.Equal(c.BindingRef, ref[:])
}

// VerifyCommitment checks that c is m's exact binding's commitment (BindsTo), and that the signature verifies by m.RootKey over the
// commitment's signed bytes.
func VerifyCommitment(c rulesupport.SupportCommitment, m assignment.Identity) error {
	if !BindsTo(c, m) {
		return fmt.Errorf("%w: commitment is not by the current binding of %x", rulesupport.ErrSupport, m.StakingID)
	}
	msg, err := c.SignedBytes()
	if err != nil {
		return errors.Join(rulesupport.ErrSupport, err)
	}
	if len(c.Sig) != 65 {
		return fmt.Errorf("%w: signature length", rulesupport.ErrSupport)
	}
	if err := possession.VerifySignature(m.RootKey, c.Sig, msg); err != nil {
		return errors.Join(rulesupport.ErrSupport, err)
	}
	return nil
}

// PruneSupport drops the entries of every binding outside keep: the acknowledged committee and any pending K (design section 7.3). An entry of a
// kept staking id whose generation, key or binding ref is no longer that binding's is dropped too, because it can never count again.
func PruneSupport(t rulesupport.SupportTable, keep []assignment.Identity) rulesupport.SupportTable {
	var out []rulesupport.SupportCommitment
	for _, e := range t.Entries {
		for _, m := range keep {
			if BindsTo(e, m) {
				out = append(out, e)
				break
			}
		}
	}
	return rulesupport.SupportTable{Entries: out}
}

// RuleSupportBatches splits commitments (strictly ascending by (stakingID, ruleId)) into the RuleSupport controls that order them: at most
// vrschema.MaxRuleSupportCommitments (64) each, in order, so every batch is itself strictly ascending. A member's support of a full schedule's
// 65 rules is two controls (bft-core#1398): the per-control bound is a frozen block-validity bound.
func RuleSupportBatches(cs []rulesupport.SupportCommitment) [][]rulesupport.SupportCommitment {
	var out [][]rulesupport.SupportCommitment
	for len(cs) > 0 {
		n := min(len(cs), vrschema.MaxRuleSupportCommitments)
		out = append(out, append([]rulesupport.SupportCommitment(nil), cs[:n]...))
		cs = cs[n:]
	}
	return out
}

// ApplyRuleSupport is control op 4: 1 to 64 commitments (strictly ascending by (stakingID, ruleId), checked by the codec), each by the
// exact current binding of a member of the acknowledged committee or of a pending K, on the root network, for a rule of the committed
// schedule. They enter the table.
func ApplyRuleSupport(t rulesupport.SupportTable, network uint64, cs []rulesupport.SupportCommitment, members []assignment.Identity, schedule []epochrules.Activation) (rulesupport.SupportTable, error) {
	if len(cs) == 0 || len(cs) > vrschema.MaxRuleSupportCommitments {
		return t, fmt.Errorf("%w: %d commitments", rulesupport.ErrSupport, len(cs))
	}
	eff := epochrules.Effective(schedule)
	for i, c := range cs {
		if c.Network != network {
			return t, fmt.Errorf("%w: commitment %d names network %d", rulesupport.ErrSupport, i, c.Network)
		}
		if _, ok := eff[vrword.Word(c.RuleID)]; !ok {
			return t, fmt.Errorf("%w: commitment %d names no scheduled rule", rulesupport.ErrSupport, i)
		}
		m, ok := memberByID(members, c.StakingID)
		if !ok {
			return t, fmt.Errorf("%w: commitment %d is not by a committee binding", rulesupport.ErrSupport, i)
		}
		if err := VerifyCommitment(c, m); err != nil {
			return t, fmt.Errorf("commitment %d: %w", i, err)
		}
	}
	return t.Add(cs...)
}

func memberByID(ms []assignment.Identity, id []byte) (assignment.Identity, bool) {
	for _, m := range ms {
		if bytes.Equal(m.StakingID, id) {
			return m, true
		}
	}
	return assignment.Identity{}, false
}

// SupportInput is the rule-support gate of a Prepare (and its Freeze) for a primary J at successor epoch e_J (design section 7.3).
type SupportInput struct {
	Network        uint64
	SuccessorEpoch uint64
	// Schedule is the root's committed schedule (root-latched entries included).
	Schedule []epochrules.Activation
	Table    rulesupport.SupportTable
	Evidence vrschema.RuleSupportEvidence
	// Readiness is the certificate's readiness, one per successor in identity order; J the successor identities, K the acknowledged
	// committee with its exact current bindings and committed weights.
	Readiness    []vrschema.Readiness
	IntentDigest []byte
	J, K         []assignment.Identity
}

// RequiredRules are the rules a successor readiness must support for a successor at root epoch e: the effective ones (latched included)
// with E <= e + 1, ascending by rule id.
func RequiredRules(schedule []epochrules.Activation, e uint64) []epochrules.Activation {
	return requiredRules(schedule, e)
}

// requiredRules lists every effective rule with E <= e_J + 1, the epoch J's recovery would reach.
func requiredRules(schedule []epochrules.Activation, e uint64) []epochrules.Activation {
	var out []epochrules.Activation
	for _, a := range epochrules.Effective(schedule) {
		if e == ^uint64(0) || a.RootEpoch <= e+1 {
			out = append(out, a)
		}
	}
	sort.Slice(out, func(i, j int) bool { return bytes.Compare(out[i].RuleID[:], out[j].RuleID[:]) < 0 })
	return out
}

// VerifyRuleSupport is the gate, for every effective rule with E <= e_J + 1:
//
//	(a) fresh support from every member of J, in its readiness; a latched rule may instead be covered by that member's committed
//	    table entry (a latched rule needs no new commitment);
//	(b) for every rule not yet latched, committed support by K members' exact current bindings over strictly more than 2/3 of K's
//	    committed weight, from referenced table entries, fresh commitments or this intent's K-member readiness. A latched rule is
//	    already in force for K.
//
// Evidence that is malformed or by another binding refuses; insufficient support is ErrSupportWait.
func VerifyRuleSupport(in SupportInput) error {
	rules := requiredRules(in.Schedule, in.SuccessorEpoch)
	eff := epochrules.Effective(in.Schedule)
	if len(in.Readiness) != len(in.J) {
		return fmt.Errorf("%w: %d readiness for %d successors", rulesupport.ErrSupport, len(in.Readiness), len(in.J))
	}
	// Every commitment the certificate and the evidence carry is in scope (the root network, a rule of the committed schedule), whether
	// or not a gate is due now, and J's commitments materialize into a valid bounded table: admission and the committed transition agree
	// (review #1172, astra 2).
	for i, r := range in.Readiness {
		for j, c := range r.Commitments {
			if err := commitmentInScope(c, in.Network, eff); err != nil {
				return fmt.Errorf("readiness %d commitment %d: %w", i, j, err)
			}
		}
	}
	for i, c := range in.Evidence.Fresh {
		if err := commitmentInScope(c, in.Network, eff); err != nil {
			return fmt.Errorf("fresh commitment %d: %w", i, err)
		}
	}
	for i, r := range in.Evidence.KReadiness {
		for j, c := range r.Commitments {
			if err := commitmentInScope(c, in.Network, eff); err != nil {
				return fmt.Errorf("K readiness %d commitment %d: %w", i, j, err)
			}
		}
	}
	if _, err := MaterializeJ(in.Table, in.Readiness, in.J); err != nil {
		return fmt.Errorf("%w: J's support does not materialize: %w", rulesupport.ErrSupport, err)
	}
	ev := in.Evidence
	// every evidence item must verify, whether or not it is needed
	var pool []rulesupport.SupportCommitment
	for _, ref := range ev.Refs {
		c, ok := in.Table.Find(ref)
		if !ok {
			return fmt.Errorf("%w: reference %x is not a committed table entry", rulesupport.ErrSupport, ref)
		}
		pool = append(pool, c)
	}
	byID := func(id []byte) (assignment.Identity, bool) {
		if m, ok := memberByID(in.K, id); ok {
			return m, true
		}
		return memberByID(in.J, id)
	}
	for i, c := range ev.Fresh {
		m, ok := byID(c.StakingID)
		if !ok || c.Network != in.Network {
			return fmt.Errorf("%w: fresh commitment %d is not by a J or K binding", rulesupport.ErrSupport, i)
		}
		if err := VerifyCommitment(c, m); err != nil {
			return err
		}
		pool = append(pool, c)
	}
	for i, r := range ev.KReadiness {
		if !bytes.Equal(r.IntentDigest, in.IntentDigest) {
			return fmt.Errorf("%w: K readiness %d is for another intent", rulesupport.ErrSupport, i)
		}
		id, err := vrschema.KReadinessStakingID(r)
		if err != nil {
			return errors.Join(rulesupport.ErrSupport, err)
		}
		m, ok := memberByID(in.K, id)
		if !ok {
			return fmt.Errorf("%w: K readiness %d is not by a K member", rulesupport.ErrSupport, i)
		}
		env, err := r.EnvelopeBytes()
		if err != nil {
			return errors.Join(rulesupport.ErrSupport, err)
		}
		if err := possession.VerifySignature(m.RootKey, r.EnvelopeSig, env); err != nil {
			return fmt.Errorf("%w: K readiness %d envelope: %w", rulesupport.ErrSupport, i, err)
		}
		for _, c := range r.Commitments {
			if c.Network != in.Network {
				return fmt.Errorf("%w: K readiness %d names another network", rulesupport.ErrSupport, i)
			}
			if err := VerifyCommitment(c, m); err != nil {
				return err
			}
			pool = append(pool, c)
		}
	}
	// only the support and weight checks of the required rules depend on a gate being due (review #1172 r2): every evidence item above
	// is resolved and authenticated whether or not it is needed
	if len(rules) == 0 {
		return nil
	}
	for _, a := range rules {
		// (a)
		for i, m := range in.J {
			if err := successorCovers(a, in.Network, in.Table, m, in.Readiness[i].Commitments); err != nil {
				return err
			}
		}
		// (b)
		if a.State == epochrules.ActLatched {
			continue
		}
		var have, total uint64
		for _, m := range in.K {
			total += m.Weight
			if covers(pool, m, a.RuleID, in.Network) {
				have += m.Weight
			}
		}
		if total == 0 || !(3*have > 2*total) {
			return fmt.Errorf("%w: K support %d of %d for rule %x", ErrSupportWait, have, total, a.RuleID)
		}
	}
	return nil
}

func covers(cs []rulesupport.SupportCommitment, m assignment.Identity, rule vrword.Word, network uint64) bool {
	for _, c := range cs {
		if BindsTo(c, m) &&
			bytes.Equal(c.RuleID, rule[:]) && c.Network == network {
			return true
		}
	}
	return false
}

// successorCovers is gate (a) for one rule and one successor: fresh support in its readiness, or for a latched rule its committed table
// entry.
func successorCovers(a epochrules.Activation, network uint64, table rulesupport.SupportTable, m assignment.Identity, cs []rulesupport.SupportCommitment) error {
	if covers(cs, m, a.RuleID, network) || (a.State == epochrules.ActLatched && covers(table.Entries, m, a.RuleID, network)) {
		return nil
	}
	return fmt.Errorf("%w: successor %x lacks support for rule %x", ErrSupportWait, m.StakingID, a.RuleID)
}

// VerifySuccessorSupport is what one successor's readiness must carry for the support gate (VerifyRuleSupport) to hold for it, judged on
// the readiness alone (design 5.3.3, last bullet): every commitment is for the root network and a rule of the committed schedule, and
// gate (a) holds for every effective rule with E <= e_J + 1. A root refuses a readiness that fails it, so a member may send a covering
// replacement, and no certificate that could never pass the gate is retained (review #1188 B7).
func VerifySuccessorSupport(schedule []epochrules.Activation, successorEpoch, network uint64, table rulesupport.SupportTable, m assignment.Identity,
	cs []rulesupport.SupportCommitment) error {
	eff := epochrules.Effective(schedule)
	for i, c := range cs {
		if err := commitmentInScope(c, network, eff); err != nil {
			return fmt.Errorf("commitment %d: %w", i, err)
		}
	}
	for _, a := range requiredRules(schedule, successorEpoch) {
		if err := successorCovers(a, network, table, m, cs); err != nil {
			return err
		}
	}
	return nil
}

// MaterializeJ is the table after a primary acknowledgement of J: bindings outside the new committee (and any pending K) are pruned
// first, then J's entries are added from J's own readiness (design section 7.3), and only the final table is held to the 16 x 64 bound,
// so a full committee that replaces or rotates a member materializes (review #1172). A commitment of a binding outside keep never
// enters the table.
func MaterializeJ(t rulesupport.SupportTable, readiness []vrschema.Readiness, keep []assignment.Identity) (rulesupport.SupportTable, error) {
	var cs []rulesupport.SupportCommitment
	for _, r := range readiness {
		for _, c := range r.Commitments {
			if m, ok := memberByID(keep, c.StakingID); ok && BindsTo(c, m) {
				cs = append(cs, c)
			}
		}
	}
	return PruneSupport(t, keep).Add(cs...)
}

// CommitmentsInScope requires every commitment to be for the root network and a rule of the committed schedule (latched entries included).
func CommitmentsInScope(schedule []epochrules.Activation, network uint64, cs []rulesupport.SupportCommitment) error {
	eff := epochrules.Effective(schedule)
	for i, c := range cs {
		if err := commitmentInScope(c, network, eff); err != nil {
			return fmt.Errorf("commitment %d: %w", i, err)
		}
	}
	return nil
}

// commitmentInScope requires a commitment for the root network and for a rule of the committed schedule (latched entries included).
func commitmentInScope(c rulesupport.SupportCommitment, network uint64, eff map[vrword.Word]epochrules.Activation) error {
	if c.Network != network {
		return fmt.Errorf("%w: a commitment for network %d", rulesupport.ErrSupport, c.Network)
	}
	if len(c.RuleID) != 32 {
		return fmt.Errorf("%w: rule id width", rulesupport.ErrSupport)
	}
	if _, ok := eff[vrword.Word(c.RuleID)]; !ok {
		return fmt.Errorf("%w: a commitment for rule %x, which the committed schedule does not hold", rulesupport.ErrSupport, c.RuleID)
	}
	return nil
}

// KEvidenceSupport are the verified commitments of a Freeze's rule-support evidence that are by K's exact bindings (fresh commitments and
// this intent's K-member readiness), as a table. The Freeze passed gate (b) with them, so a recovery that keeps K installed must keep them
// (design section 7.3: K's frozen, binding-scoped evidence that passed gate (b) is promoted on the recovery acknowledgement, with no new
// signature). Call it only after VerifyRuleSupport accepted the same input. Entries referenced from the committed table are already there.
func KEvidenceSupport(in SupportInput) (rulesupport.SupportTable, error) {
	var cs []rulesupport.SupportCommitment
	exactK := func(c rulesupport.SupportCommitment) bool {
		m, ok := memberByID(in.K, c.StakingID)
		return ok && BindsTo(c, m) && c.Network == in.Network
	}
	for _, c := range in.Evidence.Fresh {
		if exactK(c) {
			cs = append(cs, c)
		}
	}
	for _, r := range in.Evidence.KReadiness {
		for _, c := range r.Commitments {
			if exactK(c) {
				cs = append(cs, c)
			}
		}
	}
	return rulesupport.SupportTable{}.Add(cs...)
}
