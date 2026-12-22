package consensus

import (
	"bytes"
	"crypto"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"

	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/quorumweight"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/votesig"
	"github.com/unicitynetwork/bft-go-base/types"
)

// ErrSigningConflict is a confirmed conflict between this root's retained signing state and a certificate a peer served: this root must not sign
// again until an operator has seen it (#1611). Nothing automatic clears it, and retrying an installation never restores signing under it.
var ErrSigningConflict = errors.New("the retained signing state conflicts with a peer's certificate")

// ErrSigningUnavailable is a retained signing state that cannot be read right now, or a certificate whose statement for this root's key cannot be
// established. It is transient and it is never agreement: a root that meets it signs nothing, stays up and asks again.
var ErrSigningUnavailable = errors.New("the retained signing state cannot be read")

// SigningConflict compares a certificate a peer served with this root's retained signing state, and reports a conflict -- or a comparison it could
// not make -- when there is one. It can only ever refuse: a certificate that does not contradict the retained state is no evidence that the state is
// the original one, so this is a cross-check before an installation or a resume (#1611), never a clearance.
//
// The certificate's statement for this root's key is what this root's own signatures in it authenticate under the roster of the certificate's epoch:
// a signature of this node ID that does not verify with that roster's key proves nothing either way, and the comparison is unavailable rather than
// clean. Against it are compared, and nothing else:
//
//   - the round, against the mark of the same epoch. This root records every decision it releases, and raises its highest signed round with it,
//     before the signature leaves, so a statement of this key at a round above the mark of that epoch proves that signatures above the mark exist.
//     The mark belongs to the epoch of the store's safety record (its anchor, or the genesis epoch): a certificate of another epoch is not ordered
//     against it.
//   - the complete statement this root retained for the slot: the recorded decision, else the vote the store kept beside the marks when it is the
//     vote of the slot -- with the endorsement that vote carried. A vote and a timeout are different statements and may both exist for one round, and
//     a slot this root retains nothing for says nothing at all. Every signed part is compared: the vote preimage (round data, timestamp and commit
//     side), the seal bytes and, in a UTB epoch, the endorsed trust-base entry. The signature bytes are not part of the statement.
//
// A retained statement that cannot be read is this root's own contradiction (ErrSigningConflict), and a certificate whose statement for this key
// cannot be read is not agreement (ErrSigningUnavailable).
func (x *ConsensusManager) SigningConflict(cert *drctypes.QuorumCert) error {
	if cert == nil || cert.VoteInfo == nil || x.safety == nil {
		return nil
	}
	author := x.safety.peerID
	if author == "" || !namesSigner(cert, author) {
		return nil
	}
	if cert.GetRound() == drctypes.GenesisRootRound {
		return nil // the genesis certificate is made at genesis, not by the signing path: no mark or decision is about it
	}
	epoch, round := cert.VoteInfo.Epoch, cert.VoteInfo.RoundNumber
	state, err := x.signingState(false)
	if err != nil {
		return err
	}
	cfg, err := x.signingConfig(epoch)
	if err != nil {
		return err
	}
	theirs, err := x.attestedStatement(cfg, cert, author)
	if errors.Is(err, errNoStatementOfThisRoot) {
		return nil // a certificate that stands without this root's entry says nothing about its key
	}
	if err != nil {
		return fmt.Errorf("%w: the certificate of epoch %d round %d: %v", ErrSigningUnavailable, epoch, round, err)
	}
	if mark, comparable := state.MarkOf(epoch); comparable && round > mark {
		return fmt.Errorf("%w: a certificate carries this root's statement for epoch %d round %d, above the highest round this root recorded signing there (%d)",
			ErrSigningConflict, epoch, round, mark)
	}
	ours, retained, err := x.retainedStatement(cfg, state, epoch, round)
	if err != nil || !retained {
		return err
	}
	if part := ours.differs(theirs); part != "" {
		return fmt.Errorf("%w: this root retained a different vote for epoch %d round %d than the certificate carries (%s differs)",
			ErrSigningConflict, epoch, round, part)
	}
	return nil
}

// retainedStatement is the complete statement this root retained for the vote of a slot: the recorded decision, else the vote kept beside the marks
// when it is that slot's. retained is false when this root keeps neither, which proves nothing.
func (x *ConsensusManager) retainedStatement(cfg votesig.Config, state storage.SigningState, epoch, round uint64) (voteStatement, bool, error) {
	statement, _, err := x.retainedDecision(storage.DecisionVote, epoch, round)
	if err != nil {
		if errors.Is(err, storage.ErrCorruptDecision) {
			return voteStatement{}, false, fmt.Errorf("%w: the decision of epoch %d round %d: %v", ErrSigningConflict, epoch, round, err)
		}
		return voteStatement{}, false, fmt.Errorf("%w: %v", ErrSigningUnavailable, err)
	}
	if statement != nil {
		ours, err := recordedVoteStatement(cfg, statement)
		if err != nil {
			return voteStatement{}, false, fmt.Errorf("%w: the decision this root recorded for epoch %d round %d cannot be read: %v", ErrSigningConflict, epoch, round, err)
		}
		return ours, true, nil
	}
	if state.LastVote == nil || state.LastVoteKind != storage.VoteMsg {
		return voteStatement{}, false, nil
	}
	var vote abdrc.VoteMsg
	if err := types.Cbor.Unmarshal(state.LastVote, &vote); err != nil {
		return voteStatement{}, false, fmt.Errorf("%w: the vote this root kept cannot be decoded: %v", ErrSigningConflict, err)
	}
	if vote.VoteInfo == nil || vote.VoteInfo.Epoch != epoch || vote.VoteInfo.RoundNumber != round {
		return voteStatement{}, false, nil // the kept vote is of another slot (CheckSigningContinuity validates it)
	}
	ours, err := messageStatement(cfg, &vote, x.safety.peerID)
	if err != nil {
		return voteStatement{}, false, fmt.Errorf("%w: the vote this root kept for epoch %d round %d cannot be read: %v", ErrSigningConflict, epoch, round, err)
	}
	return ours, true, nil
}

// voteStatement is the complete signed statement of one vote, in the parts the scheme signs: the scheme 2 vote preimage (absent for a legacy vote,
// whose seal signature covers the round data through the vote info hash), the native seal bytes (empty for a non-committing scheme 2 vote) and, in a
// UTB epoch, the trust-base entry the vote endorsed (empty for none). entryKnown is whether this side says which entry, if any, was endorsed.
type voteStatement struct {
	legacy     bool
	pv         []byte
	seal       []byte
	utb        bool
	entry      []byte
	entryKnown bool
}

// differs names the first signed part the two statements disagree on, empty when they are the same statement.
func (s voteStatement) differs(o voteStatement) string {
	switch {
	case s.legacy != o.legacy:
		return "signing scheme"
	case !bytes.Equal(s.pv, o.pv):
		return "vote statement (round data, timestamp or commit side)"
	case !bytes.Equal(s.seal, o.seal):
		return "seal"
	case s.utb != o.utb:
		return "endorsement envelope"
	case s.entryKnown && o.entryKnown && !bytes.Equal(s.entry, o.entry):
		return "endorsed trust-base entry"
	}
	return ""
}

// encode is the statement in the canonical layout the signing path records it in -- [pv, seal(, entry)] for scheme 2, [seal(, entry)] for legacy --
// for an operator's record. An endorsement this side cannot name is left out rather than rendered as none.
func (s voteStatement) encode() string {
	var parts [][]byte
	if !s.legacy {
		parts = append(parts, s.pv)
	}
	parts = append(parts, s.seal)
	if s.utb && s.entryKnown {
		parts = append(parts, s.entry)
	}
	raw, err := types.Cbor.Marshal(parts)
	if err != nil {
		return ""
	}
	return hex.EncodeToString(raw)
}

// recordedStatement reads a recorded vote decision's statement in the layout its epoch's scheme records: abdrc.VoteDecisionStatement for scheme 2,
// [seal bytes, entry] for a legacy UTB vote. Every part must be there: a statement with a part missing is not one this root's signing path wrote.
func recordedVoteStatement(cfg votesig.Config, statement []byte) (voteStatement, error) {
	var parts [][]byte
	if err := types.Cbor.Unmarshal(statement, &parts); err != nil {
		return voteStatement{}, fmt.Errorf("the recorded statement does not decode: %w", err)
	}
	legacy := cfg.Scheme != votesig.SchemeDomainBound
	want := 2
	if !legacy && cfg.UTB {
		want = 3
	}
	if legacy && !cfg.UTB {
		want = 1 // a legacy epoch without endorsements records no statement row; one that exists is the seal bytes alone
	}
	if len(parts) != want {
		return voteStatement{}, fmt.Errorf("the recorded statement has %d parts, the scheme of its epoch records %d", len(parts), want)
	}
	s := voteStatement{legacy: legacy, utb: cfg.UTB, entryKnown: cfg.UTB}
	if !legacy {
		s.pv, parts = parts[0], parts[1:]
	}
	s.seal = parts[0]
	if cfg.UTB {
		s.entry = parts[1]
	}
	return s, nil
}

// messageStatement is the statement of a complete vote message this root kept: the parts its own fields sign, with the endorsement the message
// itself carries. A message of another author or of the other scheme is not this root's vote of the slot.
func messageStatement(cfg votesig.Config, vote *abdrc.VoteMsg, author string) (voteStatement, error) {
	if vote.Author != author {
		return voteStatement{}, fmt.Errorf("the kept vote is signed by %q, not by this root", vote.Author)
	}
	if vote.VoteInfo == nil || vote.LedgerCommitInfo == nil {
		return voteStatement{}, errors.New("the kept vote carries no round data or commit side")
	}
	legacy := cfg.Scheme != votesig.SchemeDomainBound
	if legacy == (vote.Scheme == votesig.SchemeDomainBound) {
		return voteStatement{}, fmt.Errorf("the kept vote is of scheme %d, its epoch signs with scheme %d", vote.Scheme, cfg.Scheme)
	}
	s := voteStatement{legacy: legacy, utb: cfg.UTB}
	if legacy {
		seal, err := vote.LedgerCommitInfo.SigBytes()
		if err != nil {
			return voteStatement{}, err
		}
		s.seal = seal
	} else {
		pv, seal, _, err := drctypes.DomainBoundStatement(cfg, vote.VoteInfo, vote.LedgerCommitInfo, len(vote.SealSignature) != 0)
		if err != nil {
			return voteStatement{}, err
		}
		s.pv, s.seal = pv, seal
	}
	if cfg.UTB && votesig.IsEnvelopeUTB(vote.Envelope) {
		// the kept vote's own endorsement: the entry it signed, or none
		s.entryKnown = true
		if vote.UTB != nil {
			s.entry = vote.UTB.Unsigned
		}
	}
	return s, nil
}

// attestedStatement is the statement the certificate authenticates for author: the parts that author's signatures in it cover, each verified with
// the key the certificate's epoch's roster binds to author. A part this author's signatures do not cover is not attested; a signature that does not
// verify is an error, never a statement.
func (x *ConsensusManager) attestedStatement(cfg votesig.Config, cert *drctypes.QuorumCert, author string) (voteStatement, error) {
	if x.trustBaseStore == nil {
		return voteStatement{}, errors.New("no roster to authenticate the certificate's signatures with")
	}
	tb, err := x.trustBaseStore.GetByEpoch(cert.VoteInfo.Epoch)
	if err != nil {
		return voteStatement{}, fmt.Errorf("the roster of epoch %d: %w", cert.VoteInfo.Epoch, err)
	}
	if cert.LedgerCommitInfo == nil {
		return voteStatement{}, errors.New("the certificate carries no commit side")
	}
	legacy := cfg.Scheme != votesig.SchemeDomainBound
	if legacy == (cert.Scheme == votesig.SchemeDomainBound) {
		return voteStatement{}, fmt.Errorf("the certificate is of scheme %d, its epoch signs with scheme %d", cert.Scheme, cfg.Scheme)
	}
	verify := func(what string, data []byte, sigs map[string][]byte) error {
		sig, ok := sigs[author]
		if !ok {
			return fmt.Errorf("the certificate carries no %s signature of this root", what)
		}
		if _, err := tb.VerifySignature(data, sig, author); err != nil {
			return fmt.Errorf("this root's %s signature in the certificate does not verify: %w", what, err)
		}
		return nil
	}
	s := voteStatement{legacy: legacy, utb: cfg.UTB}
	if legacy {
		seal, err := cert.LedgerCommitInfo.SigBytes()
		if err != nil {
			return voteStatement{}, err
		}
		if err := verify("vote", seal, hexMap(cert.Signatures)); err != nil {
			// the legacy verifier skips an invalid signature of a known member: it adds no weight. When the other signatures establish the
			// quorum on their own, the certificate holds without this entry, and the entry is no statement of this root at all -- never a
			// conflict, and nothing to wait for. When they do not, the certificate proves nothing and another peer's answer is needed.
			others := maps.Clone(cert.Signatures)
			delete(others, author)
			if _, qerr := quorumweight.VerifySigned(tb, seal, others); qerr == nil {
				return voteStatement{}, fmt.Errorf("%w: %v", errNoStatementOfThisRoot, err)
			}
			return voteStatement{}, err
		}
		s.seal = seal
	} else {
		pv, seal, committing, err := drctypes.DomainBoundStatement(cfg, cert.VoteInfo, cert.LedgerCommitInfo, len(cert.SealSignatures) != 0)
		if err != nil {
			return voteStatement{}, err
		}
		if err := verify("vote", pv, hexMap(cert.Signatures)); err != nil {
			return voteStatement{}, err
		}
		if committing {
			if err := verify("seal", seal, hexMap(cert.SealSignatures)); err != nil {
				return voteStatement{}, err
			}
		}
		s.pv, s.seal = pv, seal
	}
	if _, endorsed := certUTBSignature(cert, author); cfg.UTB && votesig.IsEnvelopeUTB(cert.Envelope) && endorsed {
		// the aggregate's entry is attested for this root only by its own endorsement signature in it, which must verify. A certificate without an
		// aggregate, or whose aggregate carries no signature of this root, attests nothing about this root's endorsement: neither the vote nor the
		// seal signature covers that absence, so it is no evidence that this root endorsed nothing and the entry is not compared.
		if err := verify("endorsement", cert.UTB.Unsigned, hexMap(cert.UTB.Signatures)); err != nil {
			return voteStatement{}, err
		}
		s.entryKnown, s.entry = true, cert.UTB.Unsigned
	}
	return s, nil
}

// certUTBSignature is this root's endorsement signature in the certificate's trust-base aggregate, if it carries one.
func certUTBSignature(cert *drctypes.QuorumCert, author string) ([]byte, bool) {
	if cert.UTB == nil {
		return nil, false
	}
	sig, ok := cert.UTB.Signatures[author]
	return sig, ok
}

// errNoStatementOfThisRoot is a legacy certificate whose entry under this root's name does not verify and that reaches its quorum without it.
var errNoStatementOfThisRoot = errors.New("the certificate holds without this root's entry, which does not verify")

func hexMap[T ~[]byte](m map[string]T) map[string][]byte {
	out := make(map[string][]byte, len(m))
	for k, v := range m {
		out[k] = []byte(v)
	}
	return out
}

// HighestSignedRound is the highest round this root durably recorded a decision for in the epoch of its safety record. It is raised in the same write
// as the decision, before the signature is released, so it never runs behind what this root may have signed.
func (x *ConsensusManager) HighestSignedRound() uint64 {
	state, err := x.signingState(false)
	if err != nil {
		return 0
	}
	return state.HighestVotedRound
}

// CheckSigningContinuity reads this root's signing summary and both decision keys at the voted mark at startup, so that a state that cannot be used is never
// resumed on the strength of its own silence. An unreadable store is ErrSigningUnavailable, and a retained state that contradicts itself -- a message
// that does not decode, a message of another node, a message of another epoch than the one its marks are bound to (the genesis epoch included), a
// message above its own mark -- is ErrSigningConflict.
func (x *ConsensusManager) CheckSigningContinuity() error {
	if x.safety == nil {
		return fmt.Errorf("%w: this root has no signing history", ErrSigningUnavailable)
	}
	state, err := x.signingState(true)
	if err != nil {
		return err
	}
	if state.LastVote == nil {
		return x.checkMarkedDecisions(state, 0, 0)
	}
	if state.LastVoteKind == storage.TimeoutVoteMsg {
		if err := x.checkRetainedTimeout(state); err != nil {
			return err
		}
		var timeout abdrc.TimeoutMsg
		if err := types.Cbor.Unmarshal(state.LastVote, &timeout); err != nil {
			return fmt.Errorf("%w: %v", ErrSigningConflict, err)
		}
		return x.checkMarkedDecisions(state, storage.DecisionTimeout, timeout.Timeout.Round)
	}
	vote := abdrc.VoteMsg{}
	if err := types.Cbor.Unmarshal(state.LastVote, &vote); err != nil {
		return fmt.Errorf("%w: the vote this root retained cannot be decoded: %v", ErrSigningConflict, err)
	}
	switch {
	case vote.Author != x.safety.peerID:
		return fmt.Errorf("%w: the retained vote is signed by %q, not by this root", ErrSigningConflict, vote.Author)
	case vote.VoteInfo == nil:
		return fmt.Errorf("%w: the retained vote carries no round data", ErrSigningConflict)
	case vote.VoteInfo.Epoch != state.Epoch:
		return fmt.Errorf("%w: the retained vote is of epoch %d but this root's safety record is of epoch %d",
			ErrSigningConflict, vote.VoteInfo.Epoch, state.Epoch)
	case vote.VoteInfo.RoundNumber > state.HighestVotedRound:
		return fmt.Errorf("%w: the retained vote is of epoch %d round %d, above the highest round this root recorded signing there (%d)",
			ErrSigningConflict, vote.VoteInfo.Epoch, vote.VoteInfo.RoundNumber, state.HighestVotedRound)
	}
	return x.checkMarkedDecisions(state, storage.DecisionVote, vote.VoteInfo.RoundNumber)
}

// checkMarkedDecisions verifies the complete messages and their retained
// statements. A mark may have advanced without a decision, but the one-write
// contract requires a row for a kept scheme-2 message (or legacy UTB vote)
// at the local mark. An older kept message does not imply a missing row.
func (x *ConsensusManager) checkMarkedDecisions(state storage.SigningState, keptKind storage.DecisionKind, keptRound uint64) error {
	if len(state.Decisions) == 0 && (keptKind == 0 || keptRound != state.CheckedRound) {
		return nil
	}
	cfg, err := x.signingConfig(state.Epoch)
	if err != nil {
		return err
	}
	if len(state.Decisions) != 0 && x.safety.verifier == nil {
		return fmt.Errorf("%w: local signing verifier unavailable", ErrSigningUnavailable)
	}
	foundKept := false
	for i, row := range state.Decisions {
		for _, prior := range state.Decisions[:i] {
			if prior.Kind == row.Kind && prior.Epoch == row.Epoch && prior.Round == row.Round &&
				(!bytes.Equal(prior.Statement, row.Statement) || !bytes.Equal(prior.Message, row.Message)) {
				return fmt.Errorf("%w: journal and root disagree at decision key %02x%016x%016x", ErrSigningConflict, row.Kind, row.Epoch, row.Round)
			}
		}
		if err := x.checkMarkedDecision(cfg, row); err != nil {
			return fmt.Errorf("%w: decision key %02x%016x%016x: %v", ErrSigningConflict, row.Kind, row.Epoch, row.Round, err)
		}
		if row.Kind == keptKind && row.Round == keptRound {
			foundKept = true
			if !bytes.Equal(row.Message, state.LastVote) {
				return fmt.Errorf("%w: kept message differs from decision key %02x%016x%016x", ErrSigningConflict, row.Kind, row.Epoch, row.Round)
			}
		}
	}
	if keptKind != 0 && keptRound == state.CheckedRound && !foundKept &&
		(cfg.Scheme == votesig.SchemeDomainBound || (cfg.UTB && keptKind == storage.DecisionVote)) {
		return fmt.Errorf("%w: missing decision key %02x%016x%016x for the kept message", ErrSigningConflict, keptKind, state.Epoch, keptRound)
	}
	return nil
}

func (x *ConsensusManager) checkMarkedDecision(cfg votesig.Config, row storage.RecordedDecision) error {
	switch row.Kind {
	case storage.DecisionVote:
		var vote abdrc.VoteMsg
		if err := types.Cbor.Unmarshal(row.Message, &vote); err != nil {
			return err
		}
		if vote.VoteInfo == nil || vote.VoteInfo.Epoch != row.Epoch || vote.VoteInfo.RoundNumber != row.Round || vote.Envelope != cfg.Envelope() {
			return errors.New("vote does not match the retained slot or envelope")
		}
		message, err := messageStatement(cfg, &vote, x.safety.peerID)
		if err != nil {
			return err
		}
		statement, err := recordedVoteStatement(cfg, row.Statement)
		if err != nil {
			return err
		}
		if message.differs(statement) != "" {
			return errors.New("vote statement differs from retained message")
		}
		signed := message.pv
		if message.legacy {
			hash, err := vote.VoteInfo.Hash(crypto.SHA256)
			if err != nil || !bytes.Equal(hash, vote.LedgerCommitInfo.PreviousHash) {
				return errors.New("legacy vote info does not match the signed seal")
			}
			signed = message.seal
		}
		if err := x.safety.verifier.VerifyBytes(vote.Signature, signed); err != nil {
			return err
		}
		if !message.legacy && len(message.seal) != 0 {
			if err := x.safety.verifier.VerifyBytes(vote.SealSignature, message.seal); err != nil {
				return err
			}
		}
		if vote.UTB != nil {
			return x.safety.verifier.VerifyBytes(vote.UTB.Signature, vote.UTB.Unsigned)
		}
	case storage.DecisionTimeout:
		var timeout abdrc.TimeoutMsg
		if err := types.Cbor.Unmarshal(row.Message, &timeout); err != nil {
			return err
		}
		if timeout.Timeout == nil || timeout.Author != x.safety.peerID || timeout.Timeout.Epoch != row.Epoch || timeout.Timeout.Round != row.Round ||
			cfg.Scheme != votesig.SchemeDomainBound || timeout.Scheme != votesig.SchemeDomainBound {
			return errors.New("timeout does not match the retained slot, author or signing scheme")
		}
		statement, err := timeout.Preimage(cfg)
		if err != nil {
			return err
		}
		if !bytes.Equal(statement, row.Statement) {
			return errors.New("timeout statement differs from retained message")
		}
		return x.safety.verifier.VerifyBytes(timeout.Signature, statement)
	default:
		return errors.New("unknown decision kind")
	}
	return nil
}

// NodeID is this root's own peer identity, the name its signatures carry.
func (x *ConsensusManager) NodeID() string {
	if x == nil || x.id == "" {
		return ""
	}
	return x.id.String()
}

// SigningKey is the consensus key this root signs with, hex: the key a signing conflict record is bound to. It is read from the signer (a key in
// signer custody answers through its journal); a root whose signer names no key is named by its node ID instead, so a record is never unbound.
func (x *ConsensusManager) SigningKey() string {
	if x != nil && x.safety != nil && x.safety.signer != nil {
		if v, err := x.safety.signer.Verifier(); err == nil && v != nil {
			if pub, err := v.MarshalPublicKey(); err == nil && len(pub) != 0 {
				return hex.EncodeToString(pub)
			}
		}
	}
	return "node:" + x.NodeID()
}

// SigningEvidence renders the two sides of a conflict with a certificate for an operator's record: the complete statement this root retained for the
// certificate's slot, and the complete statement the certificate authenticates for this root's key, each in the layout the signing path records it in.
// A side that cannot be read is rendered empty; the record then says only what the comparison found.
func (x *ConsensusManager) SigningEvidence(cert *drctypes.QuorumCert) (ours, theirs string) {
	if cert == nil || cert.VoteInfo == nil || x.safety == nil {
		return "", ""
	}
	cfg, err := x.signingConfig(cert.VoteInfo.Epoch)
	if err != nil {
		return "", ""
	}
	if s, err := x.attestedStatement(cfg, cert, x.safety.peerID); err == nil {
		theirs = s.encode()
	}
	state, err := x.signingState(false)
	if err != nil {
		return "", theirs
	}
	if s, retained, err := x.retainedStatement(cfg, state, cert.VoteInfo.Epoch, cert.VoteInfo.RoundNumber); err == nil && retained {
		ours = s.encode()
	}
	return ours, theirs
}

// checkRetainedTimeout validates the timeout a store keeps beside its marks the same way: it is this root's, it is of the epoch its marks are bound
// to, and its round is one the mark covers. A timeout is not a vote, so it proves nothing about a certificate -- but a retained state that contradicts
// itself is not one this root may sign on.
func (x *ConsensusManager) checkRetainedTimeout(state storage.SigningState) error {
	var timeout abdrc.TimeoutMsg
	if err := types.Cbor.Unmarshal(state.LastVote, &timeout); err != nil {
		return fmt.Errorf("%w: the timeout this root retained cannot be decoded: %v", ErrSigningConflict, err)
	}
	if timeout.Author != x.safety.peerID {
		return fmt.Errorf("%w: the retained timeout is signed by %q, not by this root", ErrSigningConflict, timeout.Author)
	}
	if timeout.Timeout == nil {
		return fmt.Errorf("%w: the retained timeout carries no round", ErrSigningConflict)
	}
	switch {
	case timeout.Timeout.Epoch != state.Epoch:
		return fmt.Errorf("%w: the retained timeout is of epoch %d but this root's safety record is of epoch %d",
			ErrSigningConflict, timeout.Timeout.Epoch, state.Epoch)
	case timeout.Timeout.Round > state.HighestVotedRound:
		return fmt.Errorf("%w: the retained timeout is of round %d, above the highest round this root recorded signing (%d)",
			ErrSigningConflict, timeout.Timeout.Round, state.HighestVotedRound)
	}
	return nil
}

// CommittedPosition is the epoch and round of the committed head.
func (x *ConsensusManager) CommittedPosition() (epoch, round uint64) {
	blocks := x.blockStore()
	if blocks == nil {
		return 0, 0
	}
	return blocks.CommittedPosition()
}

// signingState reads the store's retained signing state with its errors. A read that failed is never a default: it is ErrSigningUnavailable, and a
// state the store read and refused is ErrSigningConflict.
func (x *ConsensusManager) signingState(audit bool) (storage.SigningState, error) {
	if x.safety == nil || x.safety.storage == nil {
		return storage.SigningState{}, fmt.Errorf("%w: this root has no signing store", ErrSigningUnavailable)
	}
	reader, ok := x.safety.storage.(interface {
		PeekSigningSummary(audit bool) (storage.SigningState, error)
	})
	if !ok {
		return storage.SigningState{}, fmt.Errorf("%w: the signing store cannot report its retained state", ErrSigningUnavailable)
	}
	state, err := reader.PeekSigningSummary(audit)
	switch {
	case err == nil:
		return state, nil
	case errors.Is(err, storage.ErrCorruptVote), errors.Is(err, storage.ErrCorruptSigningState), errors.Is(err, storage.ErrCorruptDecision):
		return storage.SigningState{}, fmt.Errorf("%w: %v", ErrSigningConflict, err)
	default:
		return storage.SigningState{}, fmt.Errorf("%w: %v", ErrSigningUnavailable, err)
	}
}

// signingConfig is the signing configuration of the epoch, as the module would use to sign there, without the admission gate: this is a comparison
// with a certificate that already exists, not a signature.
func (x *ConsensusManager) signingConfig(epoch uint64) (votesig.Config, error) {
	if x.safety == nil {
		return votesig.Config{}, fmt.Errorf("%w: this root has no signing history", ErrSigningUnavailable)
	}
	if x.safety.signing == nil {
		return votesig.Config{Scheme: votesig.SchemeLegacy}, nil
	}
	cfg, err := x.safety.signing.SigningConfig(epoch)
	if err != nil {
		return votesig.Config{}, fmt.Errorf("%w: the signing configuration of epoch %d: %v", ErrSigningUnavailable, epoch, err)
	}
	return cfg, nil
}

// retainedDecision is the decision this root retained for a slot, nil when it retains none.
func (x *ConsensusManager) retainedDecision(kind storage.DecisionKind, epoch, round uint64) (statement, message []byte, err error) {
	decisions, err := x.safety.decisions()
	if err != nil {
		return nil, nil, err
	}
	if custody, ok := decisions.(*custodySafetyStore); ok {
		return custody.comparedDecision(kind, epoch, round)
	}
	return decisions.SignedDecision(kind, epoch, round)
}

// namesSigner reports whether the certificate carries a signature of the node: the seal signatures of a committing scheme 2 certificate carry the
// same signers, so either one names a root that signed the round.
func namesSigner(cert *drctypes.QuorumCert, author string) bool {
	if _, ok := cert.Signatures[author]; ok {
		return true
	}
	_, ok := cert.SealSignatures[author]
	return ok
}
