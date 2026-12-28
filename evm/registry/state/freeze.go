package vrstate

import (
	"errors"
	"fmt"

	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	"github.com/unicitynetwork/bft-core/core/epoch/format"
	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	rulesupport "github.com/unicitynetwork/bft-core/core/epoch/rules/support"
	"github.com/unicitynetwork/bft-core/core/handoff/assignment"
	handoffview "github.com/unicitynetwork/bft-core/core/handoff/view"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-core/evm/registry/admit"
)

// VerifyOutput authenticates VR and verifies the candidate against the root facts of the frozen parent.
func (a Authority) VerifyOutput(fv handoffview.FreezeV5, stateRoot [32]byte, evmAcked bool, parent func(vrword.Word) (storage.VRFreezeFacts, error)) (storage.VerifiedVRFreeze, error) {
	var out storage.VerifiedVRFreeze
	cand, err := rootregistry.DecodeCandidateView(fv.Candidate)
	if err != nil {
		return out, errors.Join(storage.ErrHandoffRecord, storage.ErrVRFreeze, err)
	}
	if cand.Kind != assignment.KindPrimary || len(cand.SourceRef) != 32 {
		return out, fmt.Errorf("%w: a Freeze v5 carries a primary registry candidate", storage.ErrVRFreeze)
	}
	if !evmAcked && cand.Supersedes == nil {
		return out, storage.ErrAssignmentAckPending
	}
	out.Result, out.Supersedes = vrword.Word(cand.SourceRef), cand.Supersedes
	facts, err := parent(out.Result)
	if err != nil {
		return out, err
	}
	var state vradmit.OutputState
	if facts.Deployment.StandingConsent {
		members, memberErr := vradmit.MembersOf(cand.Identities)
		if memberErr != nil {
			return out, errors.Join(storage.ErrHandoffRecord, storage.ErrVRFreeze, memberErr)
		}
		state, err = VerifyStandingOutput(fv.Witness, stateRoot, a.Pins, out.Result, members)
	} else {
		state, err = VerifyOutput(fv.Witness, stateRoot, a.Pins, out.Result)
	}
	if err != nil {
		return out, errors.Join(storage.ErrHandoffRecord, storage.ErrVRFreeze, err)
	}
	if state.NativeCustodyIncumbent != (vrword.Word{}) {
		if facts.CustodyIncumbent == nil {
			return out, fmt.Errorf("%w: native custody incumbent unavailable", storage.ErrVRFreeze)
		}
		incumbent, err := facts.CustodyIncumbent()
		if err != nil {
			return out, errors.Join(storage.ErrVRFreeze, err)
		}
		if state.NativeCustodyIncumbent != incumbent {
			return out, fmt.Errorf("%w: native reservation names a different acknowledged custody assignment", storage.ErrVRFreeze)
		}
	}
	verified, err := vradmit.VerifyRegistryOutput(vradmit.Admission{
		Deployment: facts.Deployment, Candidate: cand, State: state, Acknowledged: facts.Acknowledged, Resolved: facts.Resolved,
		Verify: facts.Verify, Lifecycle: facts.Lifecycle, Fold: facts.Fold, Acked: facts.Acked, EVMAcked: facts.EVMAcked,
		PrepareUCTime: facts.PrepareUCTime, Support: vradmit.SupportInput{Table: facts.Support, Evidence: fv.RuleSupport},
		Certificate: vradmit.CertificateInput{Certificate: fv.Certificate, IntentDigest: facts.Intent.Digest, CommittedView: facts.CommittedView,
			Incumbents: facts.Incumbents, Successors: cand.Identities, Body: facts.Intent.Body, Attempt: facts.Verify.PoPContext.Attempt,
			TrustBaseBytes: facts.Intent.TrustBase, Roster: facts.Readiness},
	})
	if err != nil {
		return out, errors.Join(storage.ErrHandoffRecord, storage.ErrVRFreeze, err)
	}
	out.Support, out.StageError = vradmit.MaterializeJ(rulesupport.SupportTable{}, fv.Certificate.Readiness, cand.Identities)
	if out.StageError != nil {
		return out, nil
	}
	out.KSupport, out.RejectedBitmap = verified.KSupport, rootregistry.RejectedBitmap(cand.RegistryChanges)
	verdicts := make([]uint8, len(cand.RegistryChanges))
	for i, rc := range cand.RegistryChanges {
		verdicts[i] = uint8(rc.Verdict)
	}
	staged, err := vradmit.StageSchedule(rootregistry.RootState{}, cand.RegistryChanges, verdicts)
	out.Schedule, out.StageError = staged.StagedSchedule, err
	if err != nil {
		return out, nil
	}
	if out.Timing, out.StageError = rootregistry.AcceptedTiming(cand.RegistryChanges); out.StageError != nil {
		return out, nil
	}
	if out.Stakes, out.StageError = rootregistry.AcceptedStakes(cand.RegistryChanges); out.StageError != nil {
		return out, nil
	}

	out.Receipts, out.RetentionError = q3format.EncodeReceipts(verified.Readiness.Receipts)
	if out.RetentionError == nil {
		if facts.Deployment.StandingConsent || assignment.CandidateQualityVersion(cand.Version) {
			out.V5 = fv.Candidate
		} else {
			out.V5, out.RetentionError = verified.V5.Encode()
		}
	}
	return out, nil
}

var _ storage.VRStateAuthority = Authority{}
