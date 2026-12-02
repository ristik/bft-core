package evmstate

import (
	"errors"

	"github.com/unicitynetwork/bft-core/core/handoff/assignment"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-core/evm/assignment"
)

// PrimaryProofAuthority checks applicant proofs and verifies primary Freezes.
type PrimaryProofAuthority struct{ Authority }

func (a PrimaryProofAuthority) VerifyPrimary(req storage.PrimaryProofRequest) error {
	d := assignment.ElectionDeployment{Deployment: req.Deployment.Deployment, Election: req.Deployment.Election}
	if facts := req.Published; facts != nil {
		if !facts.Published {
			return evmassign.ErrNotPublished
		}
		_, set, err := evmassign.AssemblePoPs(req.Candidate, d, facts.Attempt, req.Proof.PoPs)
		if err != nil {
			return errors.Join(storage.ErrPrimaryProofRefused, err)
		}
		if set != facts.PopSetDigest {
			return errors.Join(storage.ErrPrimaryProofRefused, evmassign.ErrPrimaryPoP)
		}
		return nil
	}
	facts, err := a.Authority.VerifyPrimary(req.Proof.Witness, req.CertifiedRoot, req.Candidate.ResultID())
	if err != nil {
		return err
	}
	return evmassign.VerifyPrimary(req.Candidate, d, facts, req.Proof.PoPs)
}

var _ storage.PrimaryAuthority = PrimaryProofAuthority{}
