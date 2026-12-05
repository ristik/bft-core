package q3format

// VerifyHandoffReadiness checks an ordinary handoff with the genesis-pinned
// protocol. The caller authenticates the enclosing intent and deals with exact-K recovery.
func VerifyHandoffReadiness(cfg ProtocolConfig, b BodyV3, c ReceiptContext, preimage []byte, receipts []Receipt) error {
	if b.Config != cfg || c != ContextFor(b, c.Attempt, c.CandidateDigest) || c.Network != cfg.Network || c.Genesis != cfg.Genesis {
		return ErrReceiptContext
	}
	if !cfg.Derived() {
		return VerifyReceipts(b, c, receipts)
	}
	roster, err := SuccessorRoster(b, c.Attempt, c.CandidateDigest, preimage)
	if err != nil {
		return err
	}
	_, err = VerifyReadinessQuorum(b, c, receipts, roster)
	return err
}
