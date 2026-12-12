package consensus

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/votesig"
	"github.com/unicitynetwork/bft-go-base/types"
)

// ErrSigningConflict is a confirmed conflict between this root's retained signing state and a certificate a peer served: this root must not sign
// again until an operator has seen it (#1611). Nothing automatic clears it, and retrying an installation never restores signing under it.
var ErrSigningConflict = errors.New("the retained signing state conflicts with a peer's certificate")

// ErrSigningUnavailable is a retained signing state that cannot be read right now. It is transient: a start that meets it signs nothing, stays
// up and asks again.
var ErrSigningUnavailable = errors.New("the retained signing state cannot be read")

// SigningConflict compares a certificate a peer served with this root's retained signing state, and reports a conflict -- or a state it could not
// read -- when there is one. It can only ever refuse: a certificate that does not contradict the retained state is no evidence that the state is
// the original one, so this is a cross-check before an installation resume (#1611), never a clearance.
//
// Three things are compared, and nothing else:
//
//   - the round, against the mark of its own epoch. This root records every decision it releases, and raises its highest signed round with it, before
//     the signature leaves, so a certificate that names this root's key at a round above the mark of that epoch proves that signatures above the mark
//     exist. The mark is bound to the epoch of the safety anchor, so a certificate of another epoch is not ordered against it: rounds of two epochs are
//     one number and nothing more.
//   - the statement of a slot this root still retains. A vote and a timeout are different statements and may both exist for one round, and a slot this
//     root retains nothing for says nothing at all: decisions are compacted, and legacy signing keeps one high-water mark and the last vote instead of a
//     row per timeout. Only the same slot with a different statement is a conflict, and the comparison is over every field the scheme signs, including
//     the timestamp and the entry a UTB vote endorses -- never over the signature bytes, which are not part of the statement.
//   - the message the store kept beside the marks (the legacy last vote), when it covers the slot, for a store that records decisions only from the
//     scheme that wrote them.
func (x *ConsensusManager) SigningConflict(cert *drctypes.QuorumCert) error {
	if cert == nil || cert.VoteInfo == nil || x.safety == nil {
		return nil
	}
	author := x.safety.peerID
	if author == "" || !namesSigner(cert, author) {
		return nil
	}
	epoch, round := cert.VoteInfo.Epoch, cert.VoteInfo.RoundNumber
	state, err := x.signingState()
	if err != nil {
		return err
	}
	if mark, comparable := state.MarkOf(epoch); comparable && round > mark {
		return fmt.Errorf("%w: a certificate names this root in epoch %d round %d, above the highest round this root recorded signing there (%d)",
			ErrSigningConflict, epoch, round, mark)
	}
	cfg, err := x.signingConfig(epoch)
	if err != nil {
		return err
	}
	statement, message, err := x.retainedDecision(storage.DecisionVote, epoch, round)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrSigningUnavailable, err)
	}
	switch {
	case statement != nil:
		return compareRetainedVote(cfg, author, epoch, round, statement, message, cert)
	case retainedMessageCovers(state, epoch, round):
		// a store that keeps no row for the slot: the message beside the marks is the only retained statement there is
		return compareRetainedVote(cfg, author, epoch, round, nil, state.LastVote, cert)
	}
	return nil
}

// HighestSignedRound is the highest round this root durably recorded a decision for. It is raised in the same write as the decision, before the
// signature is released, so it never runs behind what this root may have signed.
func (x *ConsensusManager) HighestSignedRound() uint64 {
	state, err := x.signingState()
	if err != nil {
		return 0
	}
	return state.HighestVotedRound
}

// CheckSigningContinuity reads this root's retained signing state without comparing it with anything, so that a state that cannot be used is never
// resumed on the strength of its own silence. An unreadable store is ErrSigningUnavailable, and a retained state that contradicts itself -- a message
// that does not decode, a message of another node, a message of an epoch the store is not anchored in, a message above its own mark -- is
// ErrSigningConflict.
func (x *ConsensusManager) CheckSigningContinuity() error {
	if x.safety == nil {
		return fmt.Errorf("%w: this root has no signing history", ErrSigningUnavailable)
	}
	state, err := x.signingState()
	if err != nil {
		return err
	}
	if state.LastVote == nil {
		return nil // nothing retained beside the marks: nothing that could contradict itself
	}
	if state.LastVoteKind == storage.TimeoutVoteMsg {
		return x.checkRetainedTimeout(state)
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
	case state.Epoch >= 2 && vote.VoteInfo.Epoch != state.Epoch:
		return fmt.Errorf("%w: the retained vote is of epoch %d but this root's safety record is anchored in epoch %d",
			ErrSigningConflict, vote.VoteInfo.Epoch, state.Epoch)
	case vote.VoteInfo.RoundNumber > state.HighestVotedRound:
		return fmt.Errorf("%w: the retained vote is of epoch %d round %d, above the highest round this root recorded signing there (%d)",
			ErrSigningConflict, vote.VoteInfo.Epoch, vote.VoteInfo.RoundNumber, state.HighestVotedRound)
	}
	return nil
}

// NodeID is this root's own peer identity, the name its signatures carry and the key a signing conflict record is bound to.
func (x *ConsensusManager) NodeID() string {
	if x == nil || x.id == "" {
		return ""
	}
	return x.id.String()
}

// SigningEvidence renders the two sides of a conflict with a certificate for an operator: the statement of the vote this root retained for the
// certificate's slot, and the statement the certificate's signature of this root covers -- the signed fields of both, never the signature bytes. A
// side this root cannot read is rendered empty; the record then says only what the comparison found.
func (x *ConsensusManager) SigningEvidence(cert *drctypes.QuorumCert) (ours, theirs string) {
	if cert == nil || cert.VoteInfo == nil || x.safety == nil {
		return "", ""
	}
	theirs = renderStatement(cert.VoteInfo, cert.LedgerCommitInfo)
	statement, message, err := x.retainedDecision(storage.DecisionVote, cert.VoteInfo.Epoch, cert.VoteInfo.RoundNumber)
	switch {
	case err == nil && statement != nil:
		ours = hex.EncodeToString(statement)
	case err == nil && message != nil:
		cfg, cerr := x.signingConfig(cert.VoteInfo.Epoch)
		if cerr != nil {
			return "", theirs
		}
		state, serr := x.signingState()
		if serr != nil || !retainedMessageCovers(state, cert.VoteInfo.Epoch, cert.VoteInfo.RoundNumber) {
			return "", theirs
		}
		if vote, verr := signedVoteOf(state.LastVote); verr == nil {
			if entry, ok := endorsedEntry(cfg, nil); ok && vote.Entry == nil {
				vote.Entry = entry
			}
			ours = renderSignedVote(vote)
		}
	}
	return ours, theirs
}

// renderStatement is a vote statement as an operator sees it: the round data and the signed commit bytes, hex.
func renderStatement(info *drctypes.RoundInfo, seal *types.UnicitySeal) string {
	if info == nil {
		return ""
	}
	commit := []byte(nil)
	if seal != nil {
		if b, err := seal.SigBytes(); err == nil {
			commit = b
		}
	}
	return renderSignedVote(signedVote{Info: *info, Commit: commit, Seal: seal != nil})
}

// renderSignedVote is the canonical, comparable rendering of a signed vote statement: its round data, its commit side and, when it endorses one, the
// trust-base entry.
func renderSignedVote(v signedVote) string {
	info, err := types.Cbor.Marshal(v.Info)
	if err != nil {
		return ""
	}
	parts := [][]byte{info, v.Commit}
	if v.Entry != nil {
		parts = append(parts, v.Entry)
	}
	raw, err := types.Cbor.Marshal(parts)
	if err != nil {
		return ""
	}
	return hex.EncodeToString(raw)
}

// checkRetainedTimeout validates the timeout a store keeps beside its marks the same way: it is this root's, it is of the epoch the store is anchored
// in, and its round is one the mark covers. A timeout is not a vote, so it proves nothing about a certificate -- but a retained state that contradicts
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
	case state.Epoch >= 2 && timeout.Timeout.Epoch != state.Epoch:
		return fmt.Errorf("%w: the retained timeout is of epoch %d but this root's safety record is anchored in epoch %d",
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
func (x *ConsensusManager) signingState() (storage.SigningState, error) {
	if x.safety == nil || x.safety.storage == nil {
		return storage.SigningState{}, fmt.Errorf("%w: this root has no signing store", ErrSigningUnavailable)
	}
	reader, ok := x.safety.storage.(interface {
		PeekSigningState() (storage.SigningState, error)
	})
	if !ok {
		return storage.SigningState{}, fmt.Errorf("%w: the signing store cannot report its retained state", ErrSigningUnavailable)
	}
	state, err := reader.PeekSigningState()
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
	return decisions.SignedDecision(kind, epoch, round)
}

// retainedMessageCovers reports whether the message the store kept beside its marks is the vote of the slot.
func retainedMessageCovers(state storage.SigningState, epoch, round uint64) bool {
	if state.LastVote == nil || state.LastVoteKind != storage.VoteMsg {
		return false
	}
	var vote abdrc.VoteMsg
	if err := types.Cbor.Unmarshal(state.LastVote, &vote); err != nil || vote.VoteInfo == nil {
		return false // a message this check cannot place is left to CheckSigningContinuity
	}
	return vote.VoteInfo.Epoch == epoch && vote.VoteInfo.RoundNumber == round
}

// signedVote is the part of a vote both sides sign: the round data, the commit side and, in a UTB epoch, the entry the vote endorses. Two votes of
// one slot with equal signedVote are the same statement; anything else is a different one.
type signedVote struct {
	Info   drctypes.RoundInfo
	Commit []byte
	Seal   bool
	Entry  []byte
}

// signedVoteOf reads a complete retained vote message as the fields its signature covers.
func signedVoteOf(message []byte) (signedVote, error) {
	var vote abdrc.VoteMsg
	if err := types.Cbor.Unmarshal(message, &vote); err != nil {
		return signedVote{}, fmt.Errorf("the vote this root retained cannot be decoded: %w", err)
	}
	if vote.VoteInfo == nil {
		return signedVote{}, errors.New("the vote this root retained carries no round data")
	}
	s, err := signedVote{Info: *vote.VoteInfo, Seal: len(vote.SealSignature) != 0}, error(nil)
	if vote.LedgerCommitInfo != nil {
		if s.Commit, err = vote.LedgerCommitInfo.SigBytes(); err != nil {
			return signedVote{}, fmt.Errorf("the commit info this root retained cannot be read: %w", err)
		}
	}
	return s, nil
}

// signedVoteOfCertificate reads the certificate's vote of author as the fields that signature covers. The signature bytes themselves are not part of
// it: two envelopes of one statement differ in what the statement does not name.
func signedVoteOfCertificate(cert *drctypes.QuorumCert, author string) (signedVote, error) {
	if cert.VoteInfo == nil {
		return signedVote{}, errors.New("the certificate carries no round data")
	}
	sealSignature, sealing := cert.SealSignatures[author]
	s := signedVote{Info: *cert.VoteInfo, Seal: sealing && len(sealSignature) != 0}
	if cert.LedgerCommitInfo != nil {
		commit, err := cert.LedgerCommitInfo.SigBytes()
		if err != nil {
			return signedVote{}, fmt.Errorf("the commit info of the certificate cannot be read: %w", err)
		}
		s.Commit = commit
	}
	if cert.UTB != nil {
		s.Entry = cert.UTB.Unsigned
	}
	return s, nil
}

// differs names the first signed field the two statements disagree on, empty when they agree.
func (s signedVote) differs(other signedVote) string {
	a, b := s.Info, other.Info
	switch {
	case a.Version != b.Version:
		return "version"
	case a.Epoch != b.Epoch:
		return "epoch"
	case a.RoundNumber != b.RoundNumber:
		return "round"
	case a.ParentRoundNumber != b.ParentRoundNumber:
		return "parent round"
	case a.Timestamp != b.Timestamp:
		return "timestamp"
	case !bytes.Equal(a.CurrentRootHash, b.CurrentRootHash):
		return "executed state"
	case s.Seal != other.Seal:
		return "commit signature"
	case !bytes.Equal(s.Commit, other.Commit):
		return "commit info"
	case s.Entry != nil && other.Entry != nil && !bytes.Equal(s.Entry, other.Entry):
		return "endorsed trust-base entry"
	}
	return ""
}

// compareRetainedVote compares a retained vote of a slot -- the recorded decision's message, else the message kept beside the marks -- with the
// certificate's statement of the same slot. The recorded statement is the winner of the slot: it is what the signing path compared against before it
// allowed the message it stored, so a message that does not decode here is this root's own contradiction, not a certificate's.
func compareRetainedVote(cfg votesig.Config, author string, epoch, round uint64, statement, message []byte, cert *drctypes.QuorumCert) error {
	ours, err := signedVoteOf(message)
	if err != nil {
		return fmt.Errorf("%w: epoch %d round %d: %v", ErrSigningConflict, epoch, round, err)
	}
	if entry, ok := endorsedEntry(cfg, statement); ok && ours.Entry == nil {
		ours.Entry = entry
	}
	theirs, err := signedVoteOfCertificate(cert, author)
	if err != nil {
		// the certificate names this root at the slot but does not carry a statement this root can compare: nothing was proven either way, so this
		// root stays fenced rather than resuming on an unreadable comparison
		return fmt.Errorf("%w: epoch %d round %d: %v", ErrSigningUnavailable, epoch, round, err)
	}
	if field := ours.differs(theirs); field != "" {
		return fmt.Errorf("%w: this root retained a different vote for epoch %d round %d than the certificate carries (%s differs)",
			ErrSigningConflict, epoch, round, field)
	}
	return nil
}

// endorsedEntry is the trust-base entry the retained statement names, for a vote of an epoch that endorses one: the last part of the recorded
// statement, whether the scheme wrote it beside the vote preimage and the seal bytes (scheme 2) or beside the seal bytes (legacy).
func endorsedEntry(cfg votesig.Config, statement []byte) ([]byte, bool) {
	if !cfg.UTB || statement == nil {
		return nil, false
	}
	var parts [][]byte
	if err := types.Cbor.Unmarshal(statement, &parts); err != nil || len(parts) < 2 {
		return nil, false
	}
	return parts[len(parts)-1], true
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
