package registry

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/unicitynetwork/bft-core/core/continuity"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	"github.com/unicitynetwork/bft-core/core/handoff/assignment"
)

// V5Of is the candidate v6 as the v5 candidate the H3 checks and the install path read: the same fields, Version 5, no Changes and no
// SourceRef (the aggregator changes are derived from the Accepted RegistryChanges, never carried twice).
func V5Of(c CandidateV6) assignment.Candidate {
	version := assignment.CandidateVersion
	if assignment.CandidateQualityVersion(c.Version) {
		version = c.Version
	}
	return assignment.Candidate{Quality: c.Quality, Version: version, Kind: c.Kind, Network: c.Network, Predecessor: c.Predecessor, Attempt: c.Attempt,
		RootMembers: c.RootMembers, OldShardEpoch: c.OldShardEpoch, OldActiveHash: c.OldActiveHash, Assignment: c.Assignment, PoPs: c.PoPs,
		Supersedes: c.Supersedes, Bindings: c.Bindings, Identities: c.Identities, Authorization: c.Authorization, ReplacedAssignment: c.ReplacedAssignment}
}

// VerifyCandidateRules is item (5) of registry-mode admission (VerifyRegistryOutput calls it, so the two cannot drift): the supersession
// rule and the H3/#85 candidate checks of the primary candidate c under the H3 context vc (Digest is filled here) and the lifecycle
// context lctx. It reads only the candidate, the installed configuration, the current and successor root and (Network, Attempt), none of
// which change between a Prepare and its Freeze, so a leader runs it before it orders a Prepare (#1306): a candidate it refuses would
// make every root refuse the Freeze.
func VerifyCandidateRules(c CandidateV6, vc assignment.VerifyContext, lctx assignment.LifecycleContext) error {
	profile, err := assignment.QualityProfile(vc.Current)
	if err != nil {
		return errors.Join(ErrH3, err)
	}
	if !c.MatchesProfile(c.IsStanding(), profile) {
		return fmt.Errorf("%w: candidate quality profile", ErrH3)
	}
	if c.Authorization == nil {
		return fmt.Errorf("%w: not a primary registry candidate", ErrH3)
	}
	auth := c.Authorization
	// (5) a supersession carries no root-side change (design section 6.3): the superseded H's changes are already installed and never
	// replayed, and an Accepted one here would have to be installed after the Commit. The carried verdicts are checked against the fold
	// in item 6, so judging them here refuses exactly what that admission would install.
	if err := supersessionChanges(c); err != nil {
		return err
	}
	// (5) the H3/#85 checks, unchanged: coupling, identities, quantization, continuity O->J and J->K, span and supersession, the
	// root-context PoP of every successor key (readiness of every member is item 9)
	v5 := V5Of(c)
	if c.IsStanding() {
		succ, err := assignment.VerifyStandingCandidateBinding(c.standingCandidate(), vc.BindingContext)
		if err != nil {
			return errors.Join(ErrH3, err)
		}
		// The protocol pins the weighted EVM rules for this codec.
		if err := assignment.VerifyInstalledWith(vc.Rules, v5, succ, vc.Current, vc.CurrentRoot); err != nil {
			return errors.Join(ErrH3, err)
		}
		if err := assignment.CheckMemberCeiling(v5, vc.Current); err != nil {
			return errors.Join(ErrH3, err)
		}
	} else if profile != 0 {
		if _, err := c.Encode(); err != nil {
			return errors.Join(ErrH3, err)
		}
		succ, err := assignment.VerifyCandidateBinding(v5, vc.BindingContext)
		if err != nil {
			return errors.Join(ErrH3, err)
		}
		if err = assignment.VerifyInstalledWith(vc.Rules, v5, succ, vc.Current, vc.CurrentRoot); err != nil {
			return errors.Join(ErrH3, err)
		}
		if vc.Derived {
			if err = assignment.CheckMemberCeiling(v5, vc.Current); err != nil {
				return errors.Join(ErrH3, err)
			}
		}
	} else {
		raw, err := v5.Encode()
		if err != nil {
			return errors.Join(ErrH3, err)
		}
		d := sha256.Sum256(raw)
		vc.Digest = d[:]
		if _, _, err := assignment.Verify(raw, vc); err != nil {
			return errors.Join(ErrH3, err)
		}
	}
	if profile != 0 {
		if err := CheckQualityCandidateCommitments(c); err != nil {
			return errors.Join(ErrH3, err)
		}
		if err := assignment.VerifyLifecycle(v5, lctx); err != nil {
			return errors.Join(ErrH3, err)
		}
		return nil
	}
	if err := errors.Join(assignment.CheckQuantized(c.Identities), assignment.CheckQuantized(auth.K)); err != nil {
		return errors.Join(ErrH3, err)
	}
	if err := assignment.VerifyLifecycle(v5, lctx); err != nil {
		return errors.Join(ErrH3, err)
	}
	if _, err := continuity.Check(assignment.Members(c.Identities), assignment.Members(auth.K), lctx.Policy); err != nil {
		return errors.Join(ErrH3, assignment.ErrContinuity, fmt.Errorf("J->K: %w", err))
	}
	return nil
}

// supersessionChanges is the supersession rule of item 5: a supersession carries no Accepted kind 6, 7 or 8 change (a rejected one
// installs nothing and is allowed). It reads the carried verdicts; item 6 requires them to equal the fold's, so a change that is
// actually Accepted cannot pass by being labelled rejected.
func supersessionChanges(c CandidateV6) error {
	if c.Supersedes == nil {
		return nil
	}
	for _, rc := range c.RegistryChanges {
		if rc.Verdict == uint64(VerdictAccepted) && (uint8(rc.Kind) == KindReplaceAggregator || uint8(rc.Kind) == KindAddPartition ||
			uint8(rc.Kind) == KindUpdatePartition) {
			return fmt.Errorf("%w: a supersession carries Accepted root-side change %d", ErrH3, rc.ID)
		}
	}
	return nil
}

// BaseChangesDigest is the native VR changes commitment over the exact ordered payloads.
func BaseChangesDigest(changes []RegistryChange) (vrword.Word, error) {
	if err := CheckRegistryBounds(changes); err != nil {
		return vrword.Word{}, err
	}
	b := vrword.Encode(vrword.Keccak([]byte("unicity.vr.changes.v1")), vrword.U64(uint64(len(changes))))
	for _, c := range changes {
		b = append(b, vrword.Encode(vrword.U64(c.ID), vrword.U64(c.Kind), vrword.Keccak(c.Payload))...)
	}
	return vrword.Keccak(b), nil
}

// CheckQualityCandidateCommitments is shared by intent/Prepare and Freeze.
// In particular a candidate cannot attach an unrelated ordered changes preimage.
func CheckQualityCandidateCommitments(c CandidateV6) error {
	q, err := assignment.DecodeQualityResult(c.Quality)
	if err != nil {
		return err
	}
	if !bytes.Equal(q.ResultId[:], c.SourceRef) {
		return fmt.Errorf("%w: quality source reference", ErrH3)
	}
	for _, change := range c.RegistryChanges {
		if change.Kind == uint64(KindCommitteeLimits) && change.Verdict == uint64(VerdictAccepted) {
			values, err := DecodeChangePayload(KindCommitteeLimits, change.Payload)
			if err != nil || values[0].(uint64) < continuity.MinGovernedSeats {
				return fmt.Errorf("%w: governed committee limits change", ErrH3)
			}
		}
	}
	base, err := BaseChangesDigest(c.RegistryChanges)
	if err != nil || base != q.BaseChanges {
		return fmt.Errorf("%w: quality base changes", ErrH3)
	}
	return nil
}
