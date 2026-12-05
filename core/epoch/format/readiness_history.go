package q3format

import (
	"crypto/sha256"
	"fmt"

	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
)

func requireFreezeCompanionHash(b BodyV3, c handoffstate.ControlState) error {
	if b.Config.Derived() && len(c.FreezeCompanionHash) != sha256.Size {
		return fmt.Errorf("%w: committed Freeze companion hash missing", ErrBinding)
	}
	return nil
}

// VerifyHandoffReadiness checks an ordinary handoff with the genesis-pinned
// protocol. The caller authenticates the enclosing intent and deals with exact-K recovery.
func VerifyHandoffReadiness(cfg ProtocolConfig, b BodyV3, c ReceiptContext, preimage []byte, receipts []Receipt) error {
	roster, err := ProjectHandoffReadiness(cfg, b, c, preimage)
	if err != nil {
		return err
	}
	return verifyProjectedReadiness(b, c, receipts, roster)
}

func verifyProjectedReadiness(b BodyV3, c ReceiptContext, receipts []Receipt, roster *ReadinessRoster) error {
	if roster == nil {
		return VerifyReceipts(b, c, receipts)
	}
	_, err := VerifyReadinessQuorum(b, c, receipts, *roster)
	return err
}

// ProjectHandoffReadiness returns the authenticated roster for a revision-4
// handoff, or nil for a legacy body that uses all-member readiness.
func ProjectHandoffReadiness(cfg ProtocolConfig, b BodyV3, c ReceiptContext, preimage []byte) (*ReadinessRoster, error) {
	legacy, err := FreezeBodyRule(cfg, b.Config)
	if err != nil {
		return nil, err
	}
	if c != ContextFor(b, c.Attempt, c.CandidateDigest) {
		return nil, ErrReceiptContext
	}
	if legacy {
		return nil, nil
	}
	roster, err := SuccessorRoster(b, c.Attempt, c.CandidateDigest, preimage)
	if err != nil {
		return nil, err
	}
	return &roster, nil
}
