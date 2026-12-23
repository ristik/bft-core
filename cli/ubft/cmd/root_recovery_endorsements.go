package cmd

import (
	"bytes"
	"fmt"

	q3format "github.com/unicitynetwork/bft-core/core/epoch/format"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/quorumweight"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
)

// recoveryEndorsementTally counts only approvals of the same prepared recovery
// from the incumbent committee committed by the local root's recovery plan.
// HTTP success alone does not establish a signer or its voting weight.
type recoveryEndorsementTally struct {
	votes     quorumweight.Tally
	threshold uint64
	frozenID  []byte
}

func (t *recoveryEndorsementTally) add(plan abdrc.HandoffApprovalMsg, receipt consensus.RecoveryEndorsement) error {
	successor, err := q3format.DecodeBody(plan.Body)
	if err != nil {
		return fmt.Errorf("recovery plan: %w", err)
	}
	incumbent, err := q3format.DecodeBody(receipt.IncumbentBody)
	if err != nil {
		return fmt.Errorf("recovery incumbent: %w", err)
	}
	// Recovery replaces an unacknowledged V3 primary. Its successor body
	// names the prior V3 body by hash, authenticating the entire roster and
	// exact threshold independently of what an endorsement endpoint claims.
	prior := incumbent.Identity()
	if incumbent.Network != successor.Network || incumbent.Epoch != successor.Epoch-1 ||
		incumbent.Config != successor.Config || !bytes.Equal(prior[:], successor.PredecessorHash) {
		return fmt.Errorf("recovery endorsement: incumbent does not match the plan")
	}
	if len(plan.Candidate) != 32 || len(receipt.FrozenParent) != 32 ||
		(len(plan.FrozenParent) != 0 && !bytes.Equal(plan.FrozenParent, receipt.FrozenParent)) {
		return fmt.Errorf("recovery endorsement: invalid candidate or frozen parent")
	}
	id := successor.Identity()
	frozen := handoffstate.D4FrozenID(id[:], successor.StateSummary, receipt.FrozenParent, plan.Candidate, plan.Attempt, prior[:])
	if t.frozenID != nil && !bytes.Equal(t.frozenID, frozen) {
		return fmt.Errorf("recovery endorsement: different prepared parent")
	}
	record := handoffstate.OrderedHandoffRecord{
		Network: incumbent.Network, Epoch: incumbent.Epoch, Attempt: plan.Attempt,
		PredecessorBodyID: prior[:], NextBodyID: id[:], FrozenID: frozen,
	}
	domain, err := storage.EndorsementBytes(record)
	if err != nil {
		return err
	}
	abortDomain, err := storage.AbortEndorsementBytes(record)
	if err != nil {
		return err
	}
	for _, member := range incumbent.Members {
		if member.NodeID != receipt.Signer {
			continue
		}
		verifier, err := abcrypto.NewVerifierSecp256k1(member.ConsensusKey)
		if err != nil || verifier.VerifyBytes(receipt.Signature, domain) != nil || verifier.VerifyBytes(receipt.AbortSignature, abortDomain) != nil {
			return fmt.Errorf("recovery endorsement: invalid signature from %q", receipt.Signer)
		}
		if err := t.votes.Add(member.NodeID, member.Weight); err != nil {
			return fmt.Errorf("recovery endorsement: %w", err)
		}
		t.threshold = incumbent.RootThreshold
		t.frozenID = frozen
		return nil
	}
	return fmt.Errorf("recovery endorsement: signer %q is not an incumbent", receipt.Signer)
}
