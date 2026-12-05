package vradmit

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/unicitynetwork/bft-core/core/epoch/format"
	rulesupport "github.com/unicitynetwork/bft-core/core/epoch/rules/support"
	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	possession "github.com/unicitynetwork/bft-core/core/handoff/possession"
	handoffview "github.com/unicitynetwork/bft-core/core/handoff/view"
)

// CertificateInput is what Freeze validity (design section 5.3.5) checks a view certificate against: the intent re-derived from committed
// history and the VR proof at P (its digest), the committed current view, the incumbents (node id and root key, in any order: the
// assembler order is derived), the candidate the certificate must carry, the successor identities in identity order, the V3 body and
// attempt the receipts are bound to, and the signing bytes of the successor trust base derived from the intent.
type CertificateInput struct {
	Certificate    handoffview.ViewCertificate
	IntentDigest   [32]byte
	CommittedView  uint64
	Incumbents     map[string][]byte
	CandidateBytes []byte
	Successors     []assignment.Identity
	Body           q3format.BodyV3
	Attempt        uint64
	TrustBaseBytes []byte
	// Roster is supplied by the genesis-pinned quorum rules.
	Roster *q3format.ReadinessRoster
}

// VerifiedReadiness relates the certificate's envelopes to the identities that
// signed them. The receipts are in canonical root node ID order.
type VerifiedReadiness struct {
	Members  []assignment.Identity
	Receipts []q3format.Receipt
	Weight   q3format.ReadinessResult
}

// ErrCertificateShape reports a certificate that does not name the intent, the candidate or the successors.
var ErrCertificateShape = errors.New("vradmit: view certificate")

func VerifyCertificate(in CertificateInput) error {
	_, err := VerifyCertificateReadiness(in)
	return err
}

// VerifyCertificateReadiness checks the assembler and every included signature
// and commitment before counting the set against the configured roster.
func VerifyCertificateReadiness(in CertificateInput) (VerifiedReadiness, error) {
	var result VerifiedReadiness
	c := in.Certificate
	a := c.Assembly
	if !bytes.Equal(a.IntentDigest, in.IntentDigest[:]) || a.Slot > in.CommittedView {
		return result, fmt.Errorf("%w: assembly of another intent or of an uncommitted view %d", ErrCertificateShape, a.Slot)
	}
	if !bytes.Equal(a.Candidate, in.CandidateBytes) {
		return result, fmt.Errorf("%w: the assembly carries another candidate", ErrCertificateShape)
	}
	if len(in.Incumbents) == 0 {
		return result, fmt.Errorf("%w: no incumbents", ErrCertificateShape)
	}
	ids := make([]string, 0, len(in.Incumbents))
	for id := range in.Incumbents {
		ids = append(ids, id)
	}
	assembler := handoffview.Assembler(handoffview.AssemblerOrder(in.IntentDigest, ids), a.Slot)
	msg, err := a.SignedBytes()
	if err != nil {
		return result, err
	}
	if err := possession.VerifySignature(in.Incumbents[assembler], a.Sig, msg); err != nil {
		return result, fmt.Errorf("%w: the assembly is not signed by view %d's assembler %s: %w", ErrCertificateShape, a.Slot, assembler, err)
	}
	bodyID := in.Body.Identity()
	cd := sha256.Sum256(a.Candidate)
	members, receipts, err := certificateSigners(in, cd, bodyID)
	if err != nil {
		return result, err
	}
	for i, r := range c.Readiness {
		member := members[i]
		env, err := r.EnvelopeBytes()
		if err != nil {
			return result, err
		}
		if err := possession.VerifySignature(member.RootKey, r.EnvelopeSig, env); err != nil {
			return result, fmt.Errorf("%w: readiness %d envelope: %w", ErrCertificateShape, i, err)
		}
		if err := possession.VerifySignature(member.RootKey, r.TrustBaseSig, in.TrustBaseBytes); err != nil {
			return result, fmt.Errorf("%w: readiness %d trust-base signature: %w", ErrCertificateShape, i, err)
		}
		if err := verifyOwnCommitments(r.Commitments, member); err != nil {
			return result, fmt.Errorf("%w: readiness %d: %w", ErrCertificateShape, i, err)
		}
	}
	ctx := q3format.ContextFor(in.Body, in.Attempt, cd)
	if in.Roster == nil {
		if err := q3format.VerifyReceipts(in.Body, ctx, receipts); err != nil {
			return result, err
		}
	}
	slices.SortFunc(receipts, func(a, b q3format.Receipt) int { return strings.Compare(a.NodeID, b.NodeID) })
	if in.Roster != nil {
		result.Weight, err = q3format.VerifyReadinessQuorum(in.Body, ctx, receipts, *in.Roster)
		if err != nil {
			return result, err
		}
	}
	result.Members, result.Receipts = members, receipts
	return result, nil
}

func certificateSigners(in CertificateInput, cd, bodyID [32]byte) ([]assignment.Identity, []q3format.Receipt, error) {
	c := in.Certificate
	if in.Roster == nil {
		names := make([]string, len(in.Successors))
		for i, s := range in.Successors {
			names[i] = s.RootNodeID
		}
		if err := c.CheckShape(names, bodyID[:]); err != nil {
			return nil, nil, err
		}
	}
	byID := make(map[string]assignment.Identity, len(in.Successors))
	for _, m := range in.Successors {
		byID[m.RootNodeID] = m
	}
	if in.Roster != nil {
		if len(byID) != len(in.Successors) || len(byID) != len(in.Body.Members) {
			return nil, nil, fmt.Errorf("%w: successor roster does not match the body", ErrCertificateShape)
		}
		for _, root := range in.Body.Members {
			m, ok := byID[root.NodeID]
			if !ok || !bytes.Equal(m.RootKey, root.ConsensusKey) || m.Weight != root.Weight {
				return nil, nil, fmt.Errorf("%w: successor %q does not match the body", ErrCertificateShape, root.NodeID)
			}
		}
	}
	members := make([]assignment.Identity, 0, len(c.Readiness))
	receipts := make([]q3format.Receipt, 0, len(c.Readiness))
	for i, r := range c.Readiness {
		if in.Roster != nil {
			if err := handoffview.CheckReadinessContext(c.Assembly, cd, bodyID[:], r); err != nil {
				return nil, nil, fmt.Errorf("readiness %d: %w", i, err)
			}
		}
		rc, err := handoffview.DecodeReadinessReceipt(r.Receipt)
		if err != nil {
			return nil, nil, err
		}
		m, ok := byID[rc.NodeID]
		if !ok || (in.Roster != nil && i > 0 && bytes.Compare(members[i-1].StakingID, m.StakingID) >= 0) {
			return nil, nil, fmt.Errorf("%w: unknown or out-of-order readiness signer %q", ErrCertificateShape, rc.NodeID)
		}
		members = append(members, m)
		receipts = append(receipts, rc)
	}
	return members, receipts, nil
}

// verifyOwnCommitments requires every commitment of a member's readiness to be by that member's exact binding.
func verifyOwnCommitments(cs []rulesupport.SupportCommitment, m assignment.Identity) error {
	for _, c := range cs {
		if err := rulesupport.VerifyCommitment(c, m); err != nil {
			return err
		}
	}
	return nil
}
