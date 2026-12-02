package vradmit

import (
	"bytes"
	"fmt"
	"sort"
	"testing"

	"github.com/stretchr/testify/require"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	epochrules "github.com/unicitynetwork/bft-core/core/epoch/rules"
	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	rulesupport "github.com/unicitynetwork/bft-core/core/epoch/rules/support"
	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	handoffview "github.com/unicitynetwork/bft-core/core/handoff/view"
	recordcodec "github.com/unicitynetwork/bft-core/core/rootrecords/recordcodec"
	possign "github.com/unicitynetwork/bft-core/core/signingauthority/possession"
	"github.com/unicitynetwork/bft-core/evm/registry/schema"
)

// Regressions for the #1172 reviews.

// astra 2: one successor's readiness may not carry commitments the committed support state cannot take: an unscheduled rule, another
// network, or more than the table bound. Admission and the committed transition agree, even when no gate is due.
func TestReadinessCommitmentsMustEnterCommittedState(t *testing.T) {
	admit := func(w *world, schedule []epochrules.Activation, cs []rulesupport.SupportCommitment) error {
		a := w.admission()
		a.Fold.Schedule = schedule
		id, _ := possign.CustodyID(w.j[0].StakingID)
		a.Certificate.Certificate = w.certificate(0, map[uint64][]rulesupport.SupportCommitment{id: cs})
		_, err := VerifyRegistryOutput(a)
		return err
	}
	w := newWorld(t)
	var many []rulesupport.SupportCommitment
	for i := 0; i < 65; i++ {
		many = append(many, w.commitment(w.j[0], vrschema.RuleID(fmt.Sprintf("unscheduled-%d", i))))
	}
	sort.Slice(many, func(i, j int) bool { return bytes.Compare(many[i].RuleID, many[j].RuleID) < 0 })
	err := admit(w, nil, many)
	require.ErrorIs(t, err, rootregistry.ErrActivation)
	require.ErrorIs(t, err, rulesupport.ErrSupport)

	far := epochrules.Activation{RuleID: vrschema.RuleID("far"), RootEpoch: 50, State: epochrules.ActActive, ChangeID: 1}
	require.ErrorIs(t, admit(w, []epochrules.Activation{far}, many[:1]), rulesupport.ErrSupport, "one unscheduled rule, no gate due")
	require.NoError(t, admit(w, []epochrules.Activation{far}, []rulesupport.SupportCommitment{w.commitment(w.j[0], far.RuleID)}),
		"a commitment for a scheduled rule, not yet required")
	other := w.commitment(w.j[0], far.RuleID)
	other.Network = fxNetwork + 1
	msg, err := other.SignedBytes()
	require.NoError(t, err)
	other.Sig, err = w.signer(other.StakingID).signer.SignBytes(msg)
	require.NoError(t, err)
	require.ErrorIs(t, admit(w, []epochrules.Activation{far}, []rulesupport.SupportCommitment{other}), rulesupport.ErrSupport, "another network")
}

// astra 3 and sol 2: materialization prunes the outgoing bindings before the bound is enforced, so a full committee that replaces a member
// (ids 1..16 -> 2..17) or rotates a binding materializes into the final 16-member table.
func TestMaterializePrunesBeforeTheBound(t *testing.T) {
	w := newWorld(t)
	for i := uint64(6); i <= 17; i++ {
		w.members[i] = member{id: i, root: fmt.Sprintf("r%02d", i), evm: fmt.Sprintf("e%02d", i), rk: mkKey(t, byte(40+i)), ek: mkKey(t, byte(80+i))}
	}
	rule := vrschema.RuleID("fork")
	var old, next []assignment.Identity
	var table rulesupport.SupportTable
	for i := uint64(1); i <= 17; i++ {
		id := w.identity(i)
		if i <= 16 {
			old = append(old, id)
			var err error
			table, err = table.Add(w.commitment(id, rule))
			require.NoError(t, err)
		}
		if i >= 2 {
			next = append(next, id)
		}
	}
	require.Len(t, table.Entries, 16)
	var readiness []handoffview.Readiness
	for _, id := range next {
		readiness = append(readiness, handoffview.Readiness{Commitments: []rulesupport.SupportCommitment{w.commitment(id, rule)}})
	}
	got, err := MaterializeJ(table, readiness, next)
	require.NoError(t, err)
	require.Len(t, got.Entries, 16)
	for _, e := range got.Entries {
		_, ok := rulesupport.MemberByID(next, e.StakingID)
		require.True(t, ok, "only the new committee's bindings remain")
	}

	// a rotated binding: the old entry is pruned and the new one materializes
	rotated := append([]assignment.Identity(nil), old...)
	rotated[3].Generation = 2
	rs := []handoffview.Readiness{{Commitments: []rulesupport.SupportCommitment{w.commitment(rotated[3], rule)}}}
	got, err = MaterializeJ(table, rs, rotated)
	require.NoError(t, err)
	require.Len(t, got.Entries, 16)

	// a commitment of a binding outside keep never enters the table
	got, err = MaterializeJ(rulesupport.SupportTable{}, readiness, next[:3])
	require.NoError(t, err)
	require.Len(t, got.Entries, 3)
}

// astra 4: a proven network word other than the deployment's is a proven admission failure, so a Published R is due as Invalid, and
// past its expiry as Expired; neither is refused by an unconditional network guard.
func TestWrongNetworkWordIsRejectable(t *testing.T) {
	dep := rootregistry.Deployment{RootNetwork: 3, NetworkWord: vrschema.Keccak([]byte("net"))}
	r := vrschema.Keccak([]byte("R"))
	s := RejectState{Progress: 100, Output: OutputState{ResultID: r, Network: vrschema.Keccak([]byte("another network")),
		Output: vrschema.OutputRecord{State: vrschema.OutPublished, ExpiresAtProgress: 100 + vrschema.Lifetime, Predecessor: rootregistry.GenesisResult}}}
	require.True(t, AdmissionFailsAtP(s.Output, dep, rootregistry.GenesisResult, vrword.Word{}))
	require.NoError(t, VerifyReject(s, recordcodec.OutputRejected{ResultID: r, Reason: recordcodec.RejInvalid}, dep, rootregistry.GenesisResult, vrword.Word{}))
	require.ErrorIs(t, VerifyReject(s, recordcodec.OutputRejected{ResultID: r, Reason: recordcodec.RejExpired}, dep, rootregistry.GenesisResult, vrword.Word{}),
		ErrReject, "not expired yet")
	s.Progress = 100 + vrschema.Lifetime
	require.NoError(t, VerifyReject(s, recordcodec.OutputRejected{ResultID: r, Reason: recordcodec.RejExpired}, dep, rootregistry.GenesisResult, vrword.Word{}),
		"past its expiry it is Expired")
	s.Output.Output.State = vrschema.OutReserved
	s.Progress = 100
	require.ErrorIs(t, VerifyReject(s, recordcodec.OutputRejected{ResultID: r, Reason: recordcodec.RejInvalid}, dep, rootregistry.GenesisResult, vrword.Word{}),
		ErrReject, "a Reserved R is never Invalid")
}

// sol r2: with a scheduled rule not yet due (E = 50, e_J = 2), every evidence item is still resolved and authenticated: a fresh
// commitment with a forged signature, a reference absent from the committed table and a K readiness with a forged envelope are refused.
func TestEvidenceVerifiesWhenNoGateIsDue(t *testing.T) {
	w := newWorld(t)
	far := epochrules.Activation{RuleID: vrschema.RuleID("far"), RootEpoch: 50, State: epochrules.ActActive, ChangeID: 1}
	admit := func(ev handoffview.RuleSupportEvidence) error {
		a := w.admission()
		a.Fold.Schedule = []epochrules.Activation{far}
		a.Support.Evidence = ev
		_, err := VerifyRegistryOutput(a)
		return err
	}
	require.NoError(t, admit(handoffview.RuleSupportEvidence{}), "the control: no evidence, no gate due")
	good := w.commitment(w.k[0], far.RuleID)
	require.NoError(t, admit(handoffview.RuleSupportEvidence{Fresh: []rulesupport.SupportCommitment{good}}), "a valid fresh commitment")

	forged := good
	forged.Sig = make([]byte, 65)
	require.ErrorIs(t, admit(handoffview.RuleSupportEvidence{Fresh: []rulesupport.SupportCommitment{forged}}), rulesupport.ErrSupport, "a 65-zero-byte signature")

	ref, err := good.Digest()
	require.NoError(t, err)
	require.ErrorIs(t, admit(handoffview.RuleSupportEvidence{Refs: [][]byte{ref[:]}}), rulesupport.ErrSupport, "a reference absent from the committed table")

	raw, err := w.cand.Encode()
	require.NoError(t, err)
	kr := w.readiness(w.k[0], 0, raw, []rulesupport.SupportCommitment{good})
	require.NoError(t, admit(handoffview.RuleSupportEvidence{KReadiness: []handoffview.Readiness{kr}}), "a valid K readiness")
	kr.EnvelopeSig = w.readiness(w.k[1], 0, raw, nil).EnvelopeSig
	require.ErrorIs(t, admit(handoffview.RuleSupportEvidence{KReadiness: []handoffview.Readiness{kr}}), rulesupport.ErrSupport, "a forged K-readiness envelope")
}
