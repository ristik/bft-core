package handoff

import (
	"bytes"
	"crypto"
	"fmt"
	"math"

	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/quorumweight"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/votesig"
	abhash "github.com/unicitynetwork/bft-go-base/hash"
	"github.com/unicitynetwork/bft-go-base/tree/imt"
	"github.com/unicitynetwork/bft-go-base/types"
)

// OldCommitProof authenticates the control leaf under a commit-capable old QC.
// Its trust base must come from an independently verified old-epoch lineage.
//
// In an epoch of the final-handoff endorsement rule (votesig.Config.UTBFinal, #1493) it holds two separate proofs: CommitQC proves the handoff final,
// and Endorsement, a later certificate of the old epoch's empty suffix, carries the old committee's signatures of the successor trust-base entry. A proof
// without the second one proves the handoff and installs nothing (VerifyActivationProof). Both are validator evidence: neither is in the signed entry.
type OldCommitProof struct {
	_           struct{} `cbor:",toarray"`
	Profile     uint64
	Record      handoffstate.OrderedHandoffRecord
	Control     handoffstate.ControlState
	ControlPath *types.UnicityTreeCertificate
	CommitQC    *rctypes.QuorumCert
	OptionalQC  *rctypes.QuorumCert
	Endorsement *rctypes.QuorumCert // nil outside an epoch of the final-handoff endorsement rule: the encoding is then the six-item one (endorsement.go)
}

// ControlRoot is the unicity tree root the control leaf of this control state and its path lead to: the root a certificate or a commit
// seal of the block that carried the control must name.
func ControlRoot(control *handoffstate.ControlState, certificate *types.UnicityTreeCertificate) ([]byte, error) {
	if control == nil || certificate == nil || certificate.Partition != handoffstate.D4ControlPartition || certificate.Version != 1 {
		return nil, ErrProof
	}
	hasher := abhash.New(crypto.SHA256.New())
	hasher.Write(control.Digest())
	leafHash, err := hasher.Sum()
	if err != nil {
		return nil, ErrProof
	}
	path := []*imt.PathItem{imt.NewPathItem(handoffstate.D4ControlPartition.Bytes(), leafHash)}
	for _, step := range certificate.HashSteps {
		if step == nil || step.Key == handoffstate.D4ControlPartition {
			return nil, ErrProof
		}
		path = append(path, step.ToIMTPathItem())
	}
	root, err := imt.IndexTreeOutput(path, handoffstate.D4ControlPartition.Bytes(), crypto.SHA256)
	if err != nil {
		return nil, ErrProof
	}
	return root, nil
}

// verifyOldQC verifies a commit QC of the old epoch by that epoch's own rule: cfg is the old epoch's signing configuration, and the
// certificate must be in the wire form it requires. A zero configuration is the legacy one. The time of the commit seal is checked when the certificate
// commits: the endorsement certificate of a handoff may follow a round gap and commit nothing.
func verifyOldQC(qc *rctypes.QuorumCert, tb *types.RootTrustBaseV1, cfg votesig.Config) error {
	if qc == nil || qc.VoteInfo == nil || qc.LedgerCommitInfo == nil || qc.GetRound() <= rctypes.GenesisRootRound || len(qc.Signatures) == 0 {
		return ErrProof
	}
	sealTimeMissing := qc.LedgerCommitInfo.RootChainRoundNumber != 0 && qc.LedgerCommitInfo.Timestamp < types.GenesisTime
	if cfg.Scheme == votesig.SchemeDomainBound {
		// a scheme 2 certificate has no vote info timestamp; its seal still carries one, and both signature maps are verified, strictly
		if qc.LedgerCommitInfo.GetVersion() != 1 || sealTimeMissing {
			return ErrProof
		}
		if err := qc.VerifyScheme(tb, cfg); err != nil {
			return fmt.Errorf("%w: %w", ErrProof, err)
		}
		return nil
	}
	if qc.Scheme != 0 && qc.Scheme != votesig.SchemeLegacy {
		return fmt.Errorf("%w: %w: certificate is scheme %d, its epoch requires scheme 1", ErrProof, votesig.ErrScheme, qc.Scheme)
	}
	if qc.VoteInfo.GetVersion() != 1 || qc.LedgerCommitInfo.GetVersion() != 1 || qc.VoteInfo.Timestamp < types.GenesisTime || sealTimeMissing {
		return ErrProof
	}
	if err := qc.IsValid(); err != nil {
		return fmt.Errorf("%w: %v", ErrProof, err)
	}
	h, err := qc.VoteInfo.Hash(crypto.SHA256)
	if err != nil || !bytes.Equal(h, qc.LedgerCommitInfo.PreviousHash) {
		return ErrProof
	}
	bs, err := qc.LedgerCommitInfo.SigBytes()
	if err != nil {
		return ErrProof
	}
	if _, err := quorumweight.VerifySignedStrict(tb, bs, qc.Signatures); err != nil {
		return ErrProof
	}
	if err := qc.VerifyEnvelopeAndUTB(tb, cfg); err != nil {
		return fmt.Errorf("%w: %w", ErrProof, err)
	}
	return nil
}

// VerifyOldCommitProof verifies the proof with the old epoch in the legacy signing scheme (the default of every verifier that has no
// signing configuration of its own); VerifyOldCommitProofSigning takes the old epoch's configuration.
func VerifyOldCommitProof(p OldCommitProof, tb *types.RootTrustBaseV1, expected ...Context) (VerifiedRecord, error) {
	return VerifyOldCommitProofSigning(p, tb, votesig.Config{Scheme: votesig.SchemeLegacy}, expected...)
}

// VerifyOldCommitProofSigning is VerifyOldCommitProof by the rule of the old epoch: cfg is that epoch's signing configuration, and its
// commit QC (and the optional one) must be in the wire form the configuration requires. It says that the handoff is final, and in an epoch of the final-handoff
// endorsement rule no more than that: an epoch is installed only from what VerifyActivationProof accepts.
func VerifyOldCommitProofSigning(p OldCommitProof, tb *types.RootTrustBaseV1, cfg votesig.Config, expected ...Context) (VerifiedRecord, error) {
	domainBound := cfg.Scheme == votesig.SchemeDomainBound
	if len(expected) > 1 {
		return VerifiedRecord{}, ErrProof
	}
	zero := make([]byte, 32)
	if tb == nil || p.Profile != handoffstate.D4Profile || !p.Record.Valid() || p.Record.Network != uint64(tb.NetworkID) || p.Record.Epoch != tb.Epoch || !p.Control.Matches(p.Record) || len(p.Control.PreviousDigest) != 32 || bytes.Equal(p.Record.FrozenID, zero) || bytes.Equal(p.Record.NextBodyID, zero) || bytes.Equal(p.Record.SuccessorTRHash, zero) {
		return VerifiedRecord{}, ErrProof
	}
	if len(expected) == 1 {
		c := expected[0]
		if c.Network != p.Record.Network || c.Epoch != p.Record.Epoch || c.Attempt != p.Record.Attempt || !bytes.Equal(c.Predecessor[:], p.Record.PredecessorBodyID) || p.Record.ActivationRound < c.MinActivation {
			return VerifiedRecord{}, ErrProof
		}
	}
	root, err := ControlRoot(&p.Control, p.ControlPath)
	if err != nil {
		return VerifiedRecord{}, err
	}
	qc := p.CommitQC
	if qc == nil || qc.VoteInfo == nil || qc.LedgerCommitInfo == nil {
		return VerifiedRecord{}, ErrProof
	}
	// the certificate must be in the wire form the old epoch signs with, before anything else about it is read
	if want := cfg.Scheme; (want == votesig.SchemeDomainBound) != (qc.Scheme == votesig.SchemeDomainBound) {
		return VerifiedRecord{}, fmt.Errorf("%w: %w: commit QC is scheme %d, its epoch requires scheme %d", ErrProof, votesig.ErrScheme, max(qc.Scheme, 1), max(want, 1))
	}
	c := qc.LedgerCommitInfo.RootChainRoundNumber
	if c == 0 || c < p.Record.OrderedRound || c == math.MaxUint64 || qc.GetRound() != c+1 || qc.GetParentRound() != c || qc.VoteInfo.Epoch != p.Record.Epoch || (!domainBound && (qc.VoteInfo.Timestamp == 0 || qc.LedgerCommitInfo.Timestamp > qc.VoteInfo.Timestamp)) || qc.LedgerCommitInfo.NetworkID != tb.NetworkID || qc.LedgerCommitInfo.Epoch != p.Record.Epoch || qc.LedgerCommitInfo.Timestamp == 0 || !bytes.Equal(qc.LedgerCommitInfo.Hash, root) || !bytes.Equal(qc.VoteInfo.CurrentRootHash, root) {
		return VerifiedRecord{}, ErrProof
	}
	if err := verifyOldQC(qc, tb, cfg); err != nil {
		return VerifiedRecord{}, err
	}
	// the commit of a handoff in a UTB epoch is endorsed: the certificate that commits the control record carries the old committee's endorsement of
	// the successor trust-base entry. That it is the entry the record's body implies is checked by the installer, which has the body.
	if cfg.UTB && !cfg.UTBFinal && qc.UTB == nil {
		return VerifiedRecord{}, fmt.Errorf("%w: %w: the committing certificate carries no endorsement", ErrProof, votesig.ErrUTB)
	}
	// with the final rule the two proofs stay apart: the certificate that first commits the handoff carries no endorsement, and no other epoch's proof
	// carries a second certificate
	if cfg.UTBFinal && qc.UTB != nil {
		return VerifiedRecord{}, fmt.Errorf("%w: %w: the certificate that commits the handoff carries the endorsement", ErrProof, votesig.ErrUTB)
	}
	if !cfg.UTBFinal && p.Endorsement != nil {
		return VerifiedRecord{}, fmt.Errorf("%w: %w: an endorsement certificate in an epoch without the final-handoff rule", ErrProof, votesig.ErrUTB)
	}
	if p.OptionalQC != nil {
		if p.OptionalQC.VoteInfo == nil || p.OptionalQC.GetRound() != c || p.OptionalQC.VoteInfo.Epoch != p.Record.Epoch || (!domainBound && p.OptionalQC.VoteInfo.Timestamp != qc.LedgerCommitInfo.Timestamp) || !bytes.Equal(p.OptionalQC.VoteInfo.CurrentRootHash, root) {
			return VerifiedRecord{}, ErrProof
		}
		if err := verifyOldQC(p.OptionalQC, tb, cfg); err != nil {
			return VerifiedRecord{}, err
		}
		if p.OptionalQC.LedgerCommitInfo.Timestamp < types.GenesisTime {
			return VerifiedRecord{}, ErrProof
		}
	}
	var out VerifiedRecord
	if len(expected) == 1 {
		out.Context = expected[0]
	}
	out.Kind = "commit"
	out.RecordID = [32]byte{}
	copy(out.RecordID[:], p.Record.ID())
	out.OrderRound, out.CommitSealRound = p.Record.OrderedRound, c
	copy(out.StateRoot[:], root)
	copy(out.ControlDigest[:], p.Control.Digest())
	out.SignerEpoch = p.Record.Epoch
	return out, nil
}
