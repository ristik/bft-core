package handoff

import (
	"bytes"
	"errors"
	"fmt"
	"maps"

	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/votesig"
	"github.com/unicitynetwork/bft-go-base/types"
)

// ErrNotEndorsed is returned for a handoff that is final but whose successor trust-base entry is not endorsed yet: nothing may install the next epoch
// from it, and the old committee goes on voting until the endorsement exists (#1493). Every other fault of a proof is ErrProof.
var ErrNotEndorsed = errors.New("the handoff is final, its successor trust-base entry is not endorsed yet")

// ErrFinalNeedsV3 refuses the final-handoff endorsement rule (votesig.Config.UTBFinal) for anything of the V2 handoff: its bodies, installer, delivery and
// history. The rule exists only on a chain with the V3 rules from the genesis epoch on, whose history checks the endorsed entry itself.
var ErrFinalNeedsV3 = errors.New("the final-handoff endorsement rule needs the V3 rules from the genesis epoch on")

// The two wire forms of a proof. A proof without an endorsement certificate is the six-item array it always was; the seventh item is never null.
type commitProofWire struct {
	_           struct{} `cbor:",toarray"`
	Profile     uint64
	Record      handoffstate.OrderedHandoffRecord
	Control     handoffstate.ControlState
	ControlPath *types.UnicityTreeCertificate
	CommitQC    *rctypes.QuorumCert
	OptionalQC  *rctypes.QuorumCert
}

type endorsedProofWire struct {
	_           struct{} `cbor:",toarray"`
	Profile     uint64
	Record      handoffstate.OrderedHandoffRecord
	Control     handoffstate.ControlState
	ControlPath *types.UnicityTreeCertificate
	CommitQC    *rctypes.QuorumCert
	OptionalQC  *rctypes.QuorumCert
	Endorsement *rctypes.QuorumCert
}

func (p OldCommitProof) MarshalCBOR() ([]byte, error) {
	if p.Endorsement == nil {
		return types.Cbor.Marshal(commitProofWire{Profile: p.Profile, Record: p.Record, Control: p.Control, ControlPath: p.ControlPath, CommitQC: p.CommitQC, OptionalQC: p.OptionalQC})
	}
	return types.Cbor.Marshal(endorsedProofWire{Profile: p.Profile, Record: p.Record, Control: p.Control, ControlPath: p.ControlPath, CommitQC: p.CommitQC,
		OptionalQC: p.OptionalQC, Endorsement: p.Endorsement})
}

func (p *OldCommitProof) UnmarshalCBOR(data []byte) error {
	const sevenItems = 0x87
	if len(data) != 0 && data[0] == sevenItems {
		var w endorsedProofWire
		if err := types.Cbor.Unmarshal(data, &w); err != nil {
			return err
		}
		if w.Endorsement == nil {
			return fmt.Errorf("%w: empty endorsement certificate", ErrProof)
		}
		*p = OldCommitProof{Profile: w.Profile, Record: w.Record, Control: w.Control, ControlPath: w.ControlPath, CommitQC: w.CommitQC, OptionalQC: w.OptionalQC,
			Endorsement: w.Endorsement}
		return nil
	}
	var w commitProofWire
	if err := types.Cbor.Unmarshal(data, &w); err != nil {
		return err
	}
	*p = OldCommitProof{Profile: w.Profile, Record: w.Record, Control: w.Control, ControlPath: w.ControlPath, CommitQC: w.CommitQC, OptionalQC: w.OptionalQC}
	return nil
}

// VerifyActivationProof is the check of a proof an epoch may be installed from. It is VerifyOldCommitProofSigning (the handoff is final), and in a UTB epoch
// also that the old committee has endorsed the successor trust-base entry, by the epoch's rule: the certificate that commits the handoff carries the
// endorsement or, with Config.UTBFinal, the separate later certificate does (ErrNotEndorsed while the proof has none). The returned endorsement is nil
// outside a UTB epoch. That it is of the entry the handoff implies is checked against the successor body and the predecessor entry by the caller that holds
// them (CheckEndorsedEntry).
func VerifyActivationProof(p OldCommitProof, tb *types.RootTrustBaseV1, cfg votesig.Config) (VerifiedRecord, *rctypes.UTBCertificate, error) {
	v, err := VerifyOldCommitProofSigning(p, tb, cfg)
	if err != nil {
		return VerifiedRecord{}, nil, err
	}
	switch {
	case !cfg.UTB:
		return v, nil, nil
	case !cfg.UTBFinal:
		return v, p.CommitQC.UTB, nil // VerifyOldCommitProofSigning requires it
	case p.Endorsement == nil:
		return VerifiedRecord{}, nil, ErrNotEndorsed
	}
	if err := VerifyEndorsement(p.Endorsement, p.Record, v.StateRoot[:], tb, cfg); err != nil {
		return VerifiedRecord{}, nil, err
	}
	return v, p.Endorsement.UTB, nil
}

// StrictCertificate is the certificate without the signatures an installation refuses. Consensus accepts a certificate of signing scheme 1 whose valid
// signatures reach the quorum and that also has an invalid one of a member, which counts for nothing; a proof is verified strictly. One faulty leader could
// otherwise give every root a certificate no root can install from. Such a signature is dropped with its voter's endorsement; nothing else changes, and a
// certificate without one, or of scheme 2, is returned as it is. What is left is to be verified like any other.
func StrictCertificate(qc *rctypes.QuorumCert, tb *types.RootTrustBaseV1, cfg votesig.Config) *rctypes.QuorumCert {
	if qc == nil || qc.LedgerCommitInfo == nil || tb == nil || cfg.Scheme == votesig.SchemeDomainBound {
		return qc
	}
	message, err := qc.LedgerCommitInfo.SigBytes()
	if err != nil {
		return qc
	}
	out := *qc
	for id, sig := range qc.Signatures {
		if _, err := tb.VerifySignature(message, sig, id); err == nil {
			continue
		}
		if len(out.Signatures) == len(qc.Signatures) {
			out.Signatures = maps.Clone(qc.Signatures)
			if qc.UTB != nil {
				out.UTB = &rctypes.UTBCertificate{Unsigned: qc.UTB.Unsigned, Signatures: maps.Clone(qc.UTB.Signatures)}
			}
		}
		delete(out.Signatures, id)
		if out.UTB != nil {
			delete(out.UTB.Signatures, id)
		}
	}
	return &out
}

// VerifyEndorsement checks the later certificate on its own, for the committed record and the root it was committed under, without the blocks between it
// and the commit: a certificate of the old epoch under its committee, scheme and quorum, for a block of the state-preserving suffix (it certifies the very
// root the handoff was committed under, and its parent is already past the block that carried the record), with the endorsement of exactly its voters. A
// strict quorum of them includes an honest one, which signs the entry only with a justification that proves the handoff final.
func VerifyEndorsement(e *rctypes.QuorumCert, record handoffstate.OrderedHandoffRecord, root []byte, tb *types.RootTrustBaseV1, cfg votesig.Config) error {
	bad := func(what string) error { return fmt.Errorf("%w: endorsement certificate: %s", ErrProof, what) }
	if e == nil || tb == nil || e.VoteInfo == nil || e.LedgerCommitInfo == nil || e.UTB == nil {
		return bad("incomplete")
	}
	if (cfg.Scheme == votesig.SchemeDomainBound) != (e.Scheme == votesig.SchemeDomainBound) {
		return fmt.Errorf("%w: %w: endorsement certificate is scheme %d, its epoch requires scheme %d", ErrProof, votesig.ErrScheme, max(e.Scheme, 1), max(cfg.Scheme, 1))
	}
	seal := e.LedgerCommitInfo
	switch {
	case e.VoteInfo.Epoch != record.Epoch || tb.Epoch != record.Epoch:
		return bad("of another epoch")
	case e.GetParentRound() <= record.OrderedRound || e.GetRound() <= e.GetParentRound():
		return bad("its block does not follow the commit of the handoff")
	case !bytes.Equal(e.VoteInfo.CurrentRootHash, root):
		return bad("of another state")
	case seal.RootChainRoundNumber != 0 && (seal.RootChainRoundNumber != e.GetParentRound() || e.GetRound() != e.GetParentRound()+1 || seal.Epoch != record.Epoch ||
		seal.NetworkID != tb.NetworkID || !bytes.Equal(seal.Hash, root)):
		return bad("commits outside the suffix of the handoff")
	case seal.RootChainRoundNumber == 0 && len(seal.Hash) != 0:
		return bad("half-empty commit")
	}
	return verifyOldQC(e, tb, cfg)
}

// CheckEndorsedEntry compares the endorsed bytes with the unsigned successor entry the caller derived from the handoff and the predecessor entry. A nil
// endorsement (outside a UTB epoch) has nothing to compare.
func CheckEndorsedEntry(endorsement *rctypes.UTBCertificate, entry *types.RootTrustBaseV2) error {
	if endorsement == nil {
		return nil
	}
	want, err := entry.SigBytes()
	if err != nil {
		return err
	}
	if !bytes.Equal(want, endorsement.Unsigned) {
		return fmt.Errorf("%w: %w: the old committee endorsed another successor trust-base entry than the handoff implies", ErrProof, votesig.ErrUTB)
	}
	return nil
}
