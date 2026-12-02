package evmstate_test

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"

	"github.com/unicitynetwork/bft-core/evm/pos/state"
	"github.com/unicitynetwork/bft-core/evm/pos/state/evmstatetest"
)

// These cases use a real EVM state witness. Storage separately tests the
// companion gates and which certified state root it passes to this authority.
type realAdmission struct {
	p          *evmstatetest.Published
	deployment storage.PosDeployment
}

func newRealAdmission(t *testing.T) realAdmission {
	p := evmstatetest.Load(t, "testdata/publication.json")
	return realAdmission{p: p, deployment: storage.PosDeployment{Deployment: p.Deployment.Deployment, Election: p.Deployment.Election}}
}

func (r realAdmission) admit(proof assignment.PrimaryProof, c assignment.Candidate, root [32]byte) error {
	verifier := evmstate.PrimaryProofAuthority{Authority: evmstate.Authority{Pins: r.p.Pins}}
	return verifier.VerifyPrimary(storage.PrimaryProofRequest{Proof: proof, Candidate: c, CertifiedRoot: root, Deployment: r.deployment})
}

func TestARealPublishedPrimaryIsAdmittedThroughTheRealAuthority(t *testing.T) {
	r := newRealAdmission(t)
	require.NoError(t, r.admit(assignment.PrimaryProof{Witness: r.p.Witness, PoPs: r.p.PoPs}, r.p.Candidate, r.p.StateRoot))
}

// Each refusal differs from the positive case in exactly one input.
func TestARealPrimaryProofIsRefusedForEachBreakage(t *testing.T) {
	r := newRealAdmission(t)
	good := assignment.PrimaryProof{Witness: r.p.Witness, PoPs: r.p.PoPs}
	require.NoError(t, r.admit(good, r.p.Candidate, r.p.StateRoot), "the control")

	refused := func(name string, proof assignment.PrimaryProof, c assignment.Candidate, root [32]byte) {
		t.Helper()
		require.Error(t, r.admit(proof, c, root), name)
	}

	// the root's certified state is not the one the witness proves
	otherRoot := r.p.StateRoot
	otherRoot[0] ^= 1
	refused("another IR.Hash", good, r.p.Candidate, otherRoot)

	// the witness is tampered: one byte inside it
	tampered := bytes.Clone(r.p.Witness)
	tampered[len(tampered)/2] ^= 1
	refused("a tampered witness", assignment.PrimaryProof{Witness: tampered, PoPs: r.p.PoPs}, r.p.Candidate, r.p.StateRoot)

	// the proofs: another member's signature in a member's place
	swapped := append([]assignment.EVMPoP{}, r.p.PoPs...)
	swapped[0], swapped[1] = swapped[1], swapped[0]
	refused("PoPs of other members", assignment.PrimaryProof{Witness: r.p.Witness, PoPs: swapped}, r.p.Candidate, r.p.StateRoot)
	forged := append([]assignment.EVMPoP{}, r.p.PoPs...)
	forged[0].Signature = bytes.Clone(r.p.PoPs[1].Signature)
	refused("another member's signature", assignment.PrimaryProof{Witness: r.p.Witness, PoPs: forged}, r.p.Candidate, r.p.StateRoot)

	// the candidate names another result than the witness proves
	other := r.p.Candidate
	a := *r.p.Candidate.Authorization
	a.ResultID = bytes.Clone(a.ResultID)
	a.ResultID[0] ^= 1
	other.Authorization = &a
	refused("another result", good, other, r.p.StateRoot)

	// the candidate's identity records are not the committed ones
	ids := append([]assignment.Identity{}, r.p.Candidate.Identities...)
	ids[0].OperatorPayee = bytes.Repeat([]byte{9}, len(ids[0].OperatorPayee))
	changed := r.p.Candidate
	changed.Identities = ids
	refused("another payee", good, changed, r.p.StateRoot)

	// the services judge under another deployment (another election address, another chain)
	t.Run("another deployment", func(t *testing.T) {
		r.deployment.Election[0] ^= 1
		require.Error(t, r.admit(good, r.p.Candidate, r.p.StateRoot))
	})
}

func TestPrimaryAuthorityChecksThePublishedPoPSet(t *testing.T) {
	r := newRealAdmission(t)
	a := evmstate.PrimaryProofAuthority{}
	req := storage.PrimaryProofRequest{Candidate: r.p.Candidate, Deployment: r.deployment,
		Proof: assignment.PrimaryProof{PoPs: r.p.PoPs}, Published: &r.p.Facts}
	require.NoError(t, a.VerifyPrimary(req))

	badProof := req
	badProof.Proof.PoPs = append([]assignment.EVMPoP(nil), req.Proof.PoPs...)
	badProof.Proof.PoPs[0].Signature = req.Proof.PoPs[1].Signature
	require.ErrorIs(t, a.VerifyPrimary(badProof), storage.ErrPrimaryProofRefused)

	badFacts := r.p.Facts
	req.Published = &badFacts
	badFacts.PopSetDigest[0] ^= 1
	require.ErrorIs(t, a.VerifyPrimary(req), storage.ErrPrimaryProofRefused)
	badFacts = r.p.Facts
	badFacts.Attempt++
	require.ErrorIs(t, a.VerifyPrimary(req), storage.ErrPrimaryProofRefused)
	badFacts = r.p.Facts
	badFacts.Published = false
	require.Error(t, a.VerifyPrimary(req))
}
