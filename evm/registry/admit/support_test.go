package vradmit

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
	epochrules "github.com/unicitynetwork/bft-core/core/epoch/rules"
	rulesupport "github.com/unicitynetwork/bft-core/core/epoch/rules/support"
	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	handoffview "github.com/unicitynetwork/bft-core/core/handoff/view"
	possign "github.com/unicitynetwork/bft-core/core/signingauthority/possession"
	"github.com/unicitynetwork/bft-core/evm/registry/schema"
)

// supportCase is a gate input over the fixture: J the fixture's successors with fresh commitments for rule in their readiness, K the
// given members, every K member in supporters committed in the table and referenced by the evidence.
func supportCase(t *testing.T, w *world, rule epochrules.Activation, k []assignment.Identity, supporters []assignment.Identity) SupportInput {
	var table rulesupport.SupportTable
	var refs [][]byte
	var err error
	for _, m := range supporters {
		c := w.commitment(m, rule.RuleID)
		if table, err = table.Add(c); err != nil {
			t.Fatal(err)
		}
	}
	for _, e := range table.Entries {
		d, _ := e.Digest()
		refs = append(refs, d[:])
	}
	sortRefs(refs)
	cs := map[uint64][]rulesupport.SupportCommitment{}
	for _, m := range w.j {
		id, _ := possign.CustodyID(m.StakingID)
		cs[id] = []rulesupport.SupportCommitment{w.commitment(m, rule.RuleID)}
	}
	cert := w.certificate(0, cs)
	return SupportInput{Network: fxNetwork, SuccessorEpoch: 2, Schedule: []epochrules.Activation{rule}, Table: table,
		Evidence: handoffview.RuleSupportEvidence{Refs: refs}, Readiness: cert.Readiness, IntentDigest: w.intent[:], J: w.j, K: k}
}

func sortRefs(rs [][]byte) {
	for i := range rs {
		for j := i + 1; j < len(rs); j++ {
			if string(rs[j]) < string(rs[i]) {
				rs[i], rs[j] = rs[j], rs[i]
			}
		}
	}
}

// The VT-05a RuleSupport acceptance rows: 4/5 K support admits; exactly 2/3 waits; a binding replacement invalidates the commitment;
// latched rules need no new commitment.
func TestRuleSupportGate(t *testing.T) {
	w := newWorld(t)
	rule := epochrules.Activation{RuleID: vrschema.RuleID("fork-a"), RootEpoch: 3, State: epochrules.ActActive, ChangeID: 1}
	five := []assignment.Identity{w.identity(1), w.identity(2), w.identity(3), w.identity(4), w.identity(5)}

	t.Run("4/5 of K admits", func(t *testing.T) {
		require.NoError(t, VerifyRuleSupport(supportCase(t, w, rule, five, five[:4])))
	})
	t.Run("exactly 2/3 of K waits", func(t *testing.T) {
		in := supportCase(t, w, rule, five[:3], five[:2])
		require.ErrorIs(t, VerifyRuleSupport(in), ErrSupportWait)
	})
	t.Run("a binding replacement invalidates the commitment", func(t *testing.T) {
		in := supportCase(t, w, rule, five, five[:4])
		rotated := append([]assignment.Identity(nil), five...)
		rotated[0].Generation = 2 // member 1 rotated its binding after committing
		in.K = rotated
		require.ErrorIs(t, VerifyRuleSupport(in), ErrSupportWait, "3/5 is not more than 2/3")
	})
	t.Run("a successor without fresh support waits", func(t *testing.T) {
		in := supportCase(t, w, rule, five, five)
		in.Readiness = w.certificate(0, nil).Readiness
		require.ErrorIs(t, VerifyRuleSupport(in), ErrSupportWait)
	})
	t.Run("a latched rule needs no new commitment", func(t *testing.T) {
		latched := rule
		latched.State = epochrules.ActLatched
		in := supportCase(t, w, latched, five, nil)
		in.Readiness = w.certificate(0, nil).Readiness // no fresh commitments at all
		for _, m := range w.j {
			var err error
			in.Table, err = in.Table.Add(w.commitment(m, rule.RuleID))
			require.NoError(t, err)
		}
		require.NoError(t, VerifyRuleSupport(in))
	})
	t.Run("a rule beyond e_J + 1 needs nothing", func(t *testing.T) {
		far := rule
		far.RootEpoch = 4
		in := supportCase(t, w, far, five, nil)
		in.Readiness = w.certificate(0, nil).Readiness
		require.NoError(t, VerifyRuleSupport(in))
	})
	t.Run("an unknown reference refuses", func(t *testing.T) {
		in := supportCase(t, w, rule, five, five[:4])
		in.Table = rulesupport.SupportTable{}
		err := VerifyRuleSupport(in)
		require.ErrorIs(t, err, rulesupport.ErrSupport)
		require.NotErrorIs(t, err, ErrSupportWait)
	})
	t.Run("K readiness counts as support", func(t *testing.T) {
		in := supportCase(t, w, rule, five, nil)
		raw, err := w.cand.Encode()
		require.NoError(t, err)
		for _, m := range five[:4] {
			in.Evidence.KReadiness = append(in.Evidence.KReadiness, w.readiness(m, 0, raw, []rulesupport.SupportCommitment{w.commitment(m, rule.RuleID)}))
		}
		require.NoError(t, VerifyRuleSupport(in))
	})
}

func TestLegacyRuleSupportReplayKeepsTheOriginalIncumbentTally(t *testing.T) {
	w := newWorld(t)
	rule := epochrules.Activation{RuleID: vrschema.RuleID("legacy-replay"), RootEpoch: 3, State: epochrules.ActActive, ChangeID: 1}
	k := []assignment.Identity{w.identity(1), w.identity(2), w.identity(3), w.identity(4)}
	in := supportCase(t, w, rule, k, k[:3])
	require.NoError(t, VerifyRuleSupport(in))
	// Legacy replay counted the authenticated weights exactly as stored.
	// These rows exercise the historical arithmetic independently of how
	// current assignment validation constructs K.
	zero := w.identity(5)
	zero.Weight = 0
	in.K = append(in.K, zero, in.K[0])
	require.NoError(t, VerifyRuleSupport(in))
}

func TestRuleSupportControl(t *testing.T) {
	w := newWorld(t)
	rule := vrschema.RuleID("fork-a")
	sched := []epochrules.Activation{{RuleID: rule, RootEpoch: 9, State: epochrules.ActActive, ChangeID: 1}}
	c := w.commitment(w.k[0], rule)
	tbl, err := rulesupport.ApplyRuleSupport(rulesupport.SupportTable{}, fxNetwork, []rulesupport.SupportCommitment{c}, w.k, sched)
	require.NoError(t, err)
	require.Len(t, tbl.Entries, 1)

	_, err = rulesupport.ApplyRuleSupport(rulesupport.SupportTable{}, fxNetwork, []rulesupport.SupportCommitment{w.commitment(w.identity(5), rule)}, w.k, sched)
	require.ErrorIs(t, err, rulesupport.ErrSupport, "not a committee binding")
	_, err = rulesupport.ApplyRuleSupport(rulesupport.SupportTable{}, fxNetwork+1, []rulesupport.SupportCommitment{c}, w.k, sched)
	require.ErrorIs(t, err, rulesupport.ErrSupport, "another network")
	_, err = rulesupport.ApplyRuleSupport(rulesupport.SupportTable{}, fxNetwork, []rulesupport.SupportCommitment{w.commitment(w.k[0], vrschema.RuleID("x"))}, w.k, sched)
	require.ErrorIs(t, err, rulesupport.ErrSupport, "no such rule")
	forged := c
	forged.Sig = w.commitment(w.k[1], rule).Sig
	_, err = rulesupport.ApplyRuleSupport(rulesupport.SupportTable{}, fxNetwork, []rulesupport.SupportCommitment{forged}, w.k, sched)
	require.ErrorIs(t, err, rulesupport.ErrSupport, "another key's signature")

	// a newer commitment of the pair replaces the old; pruning keeps exactly the current bindings
	again := w.commitment(w.k[0], rule)
	tbl, err = tbl.Add(again)
	require.NoError(t, err)
	require.Len(t, tbl.Entries, 1)
	rotated := append([]assignment.Identity(nil), w.k...)
	rotated[0].Generation = 2
	require.Empty(t, rulesupport.PruneSupport(tbl, rotated).Entries)
	require.Len(t, rulesupport.PruneSupport(tbl, w.k).Entries, 1)

	raw, err := tbl.Encode()
	require.NoError(t, err)
	back, err := rulesupport.DecodeSupportTable(raw)
	require.NoError(t, err)
	require.Equal(t, tbl.Entries[0].Sig, back.Entries[0].Sig)
}

// An EVM-key-only rotation keeps the staking id, generation, root key and payee, but it is a new binding: a commitment made under the old
// binding must not count for it (#1286), while a fresh commitment by the same root key does.
func TestCommitmentDoesNotSurviveEVMOnlyRotation(t *testing.T) {
	w := newWorld(t)
	rule := vrschema.RuleID("fork-a")
	sched := []epochrules.Activation{{RuleID: rule, RootEpoch: 9, State: epochrules.ActActive, ChangeID: 1}}
	old := w.k[0]
	rotated := old
	rotated.EVMNodeID = old.EVMNodeID + "-rotated"
	rotated.EVMKey = w.identity(5).EVMKey
	require.NotEqual(t, rulesupport.BindingRef(old), rulesupport.BindingRef(rotated))
	require.Equal(t, old.RootKey, rotated.RootKey)

	c := w.commitment(old, rule)
	require.NoError(t, rulesupport.VerifyCommitment(c, old))
	require.ErrorIs(t, rulesupport.VerifyCommitment(c, rotated), rulesupport.ErrSupport, "old-binding commitment against the rotated binding")

	members := append([]assignment.Identity{rotated}, w.k[1:]...)
	_, err := rulesupport.ApplyRuleSupport(rulesupport.SupportTable{}, fxNetwork, []rulesupport.SupportCommitment{c}, members, sched)
	require.ErrorIs(t, err, rulesupport.ErrSupport, "ApplyRuleSupport refuses the old-binding commitment")

	tbl, err := rulesupport.ApplyRuleSupport(rulesupport.SupportTable{}, fxNetwork, []rulesupport.SupportCommitment{c}, w.k, sched)
	require.NoError(t, err)
	require.Len(t, tbl.Entries, 1)
	require.Empty(t, rulesupport.PruneSupport(tbl, members).Entries, "prune drops the old-binding entry")
	require.Len(t, rulesupport.PruneSupport(tbl, w.k).Entries, 1, "prune keeps it for the unchanged binding")

	fresh := w.commitment(rotated, rule)
	require.NoError(t, rulesupport.VerifyCommitment(fresh, rotated))
	tbl, err = rulesupport.ApplyRuleSupport(rulesupport.SupportTable{}, fxNetwork, []rulesupport.SupportCommitment{fresh}, members, sched)
	require.NoError(t, err)
	require.Len(t, tbl.Entries, 1)

	// the binding ref is signed: rewriting it to the new binding invalidates the signature
	forged := c
	forged.BindingRef = fresh.BindingRef
	require.ErrorIs(t, rulesupport.VerifyCommitment(forged, rotated), rulesupport.ErrSupport, "replayed signature under a rewritten binding ref")
	short := c
	short.BindingRef = short.BindingRef[:31]
	require.ErrorIs(t, rulesupport.VerifyCommitment(short, old), rulesupport.ErrSupport, "shape")
}

// bft-core#1398 (astra r2): successor admission over a full root schedule with every rule due, the genesis entry included: J's readiness
// carries one fresh commitment per rule (65), K's committed table support spans 65 distinct rule ids, the gate admits, and J's support
// materializes into a valid durable table. A 66th distinct rule is past the table's bound.
func TestSupportAdmitsAFullSchedule(t *testing.T) {
	w := newWorld(t)
	sch := []epochrules.Activation{{RuleID: vrschema.RuleID("freeze-commit-expiry-v1-n24"), RootEpoch: 1, State: epochrules.ActLatched}}
	for i := uint64(1); i <= epochrules.MaxActivations; i++ {
		sch = append(sch, epochrules.Activation{RuleID: vrschema.RuleID(fmt.Sprintf("rule-%d", i)), RootEpoch: 3, State: epochrules.ActActive, ChangeID: i})
	}
	required := RequiredRules(sch, 2)
	require.Len(t, required, rulesupport.SupportRules)
	commitments := func(m assignment.Identity, rules []epochrules.Activation) []rulesupport.SupportCommitment {
		var cs []rulesupport.SupportCommitment
		for _, r := range rules {
			cs = append(cs, w.commitment(m, r.RuleID))
		}
		return cs
	}
	five := []assignment.Identity{w.identity(1), w.identity(2), w.identity(3), w.identity(4), w.identity(5)}
	var table rulesupport.SupportTable
	var err error
	for _, m := range five[:4] {
		table, err = table.Add(commitments(m, required)...)
		require.NoError(t, err)
	}
	raw, err := table.Encode()
	require.NoError(t, err, "a table of 65 distinct rules is valid")
	_, err = rulesupport.DecodeSupportTable(raw)
	require.NoError(t, err)
	var refs [][]byte
	for _, e := range table.Entries {
		d, _ := e.Digest()
		refs = append(refs, d[:])
	}
	sortRefs(refs)
	cs := map[uint64][]rulesupport.SupportCommitment{}
	for _, m := range w.j {
		id, _ := possign.CustodyID(m.StakingID)
		cs[id] = commitments(m, required)
	}
	cert := w.certificate(0, cs)
	in := SupportInput{Network: fxNetwork, SuccessorEpoch: 2, Schedule: sch, Table: table, Evidence: handoffview.RuleSupportEvidence{Refs: refs},
		Readiness: cert.Readiness, IntentDigest: w.intent[:], J: w.j, K: five}
	for _, r := range in.Readiness {
		require.Len(t, r.Commitments, rulesupport.SupportRules)
	}
	require.NoError(t, VerifyRuleSupport(in), "the successor is admitted over all 65 due rules")
	materialized, err := MaterializeJ(in.Table, in.Readiness, in.J)
	require.NoError(t, err)
	_, err = materialized.Encode()
	require.NoError(t, err)

	// the fence of the gate is kept: a successor without one due rule's commitment waits
	short := map[uint64][]rulesupport.SupportCommitment{}
	for id, c := range cs {
		short[id] = c[:len(c)-1]
	}
	in.Readiness = w.certificate(0, short).Readiness
	require.ErrorIs(t, VerifyRuleSupport(in), ErrSupportWait)

	// one distinct rule more than a full schedule can make due
	over, err := table.Add(w.commitment(five[0], vrschema.RuleID("rule-over")))
	if err == nil {
		_, err = over.Encode()
	}
	require.ErrorIs(t, err, rulesupport.ErrSupport)
}
