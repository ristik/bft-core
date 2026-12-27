package consensus

import (
	"bytes"
	gocrypto "crypto"
	"errors"
	"fmt"

	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/votesig"
	"github.com/unicitynetwork/bft-core/core/rootchain/signerjournal"
	"github.com/unicitynetwork/bft-go-base/crypto"
	"github.com/unicitynetwork/bft-go-base/types"
)

var (
	ErrTimestampNotIncreasing = errors.New("proposal timestamp is below parent timestamp")
	ErrTimestampTooFarAhead   = errors.New("proposal timestamp exceeds voter clock skew")
	// ErrTimestampOverflow is retained for callers that match it; the non-decreasing rule never increments a timestamp, so nothing returns it.
	ErrTimestampOverflow          = errors.New("parent timestamp cannot be incremented")
	ErrTimestampParentUnavailable = errors.New("parent timestamp unavailable")
	ErrAlreadyVotedForRound       = errors.New("already voted for round")
	// ErrNotSafeToVote and ErrNotSafeToTimeout classify a refusal by the voting and timeout rules (as opposed to a storage or
	// signing failure); ErrBlockNotExtendingQC and ErrHighQcRoundTooLow name the two rules the decision tests isolate.
	ErrNotSafeToVote       = errors.New("not safe to vote")
	ErrNotSafeToTimeout    = errors.New("not safe to time-out")
	ErrBlockNotExtendingQC = errors.New("block does not extend its QC")
	ErrHighQcRoundTooLow   = errors.New("timeout high QC round is smaller than the highest QC round seen")
	// ErrNoDecisionStore is returned when an epoch signs with scheme 2 but the safety storage cannot persist a decision.
	ErrNoDecisionStore = errors.New("safety storage cannot persist signing decisions")
	// ErrCommittedBlock is returned when the committed block of a committing scheme 2 vote is not the locally executed one.
	ErrCommittedBlock = errors.New("committed block does not match the executed block")
	// ErrStoredMessage is returned when the signed message recorded with a decision cannot be decoded or is not the node's own
	// message for that (epoch, round).
	ErrStoredMessage = errors.New("recorded signed message does not match its decision")
	// ErrNoUTBSource is returned by a module that must endorse the successor trust-base entry of a handoff-committing vote (the epoch is configured
	// with Config.UTB) but has no source for it: it fails closed rather than sign a vote the epoch's certificates would refuse.
	ErrNoUTBSource = errors.New("no source for the successor trust-base entry of a committing vote")
	// ErrNoSigningHistory is returned by a module with an activation gate but no signing resolver: without the authenticated
	// history an epoch's scheme is unknown, and unknown is never scheme 1.
	ErrNoSigningHistory = errors.New("no authenticated signing history for the epoch")
	ErrNoProposalStore  = errors.New("no durable proposal signing store")
)

type (
	SafetyModule struct {
		network  types.NetworkID
		peerID   string
		signer   crypto.Signer
		verifier crypto.Verifier
		storage  SafetyStorage
		// signing selects the scheme per epoch; nil keeps every vote and timeout legacy.
		signing SigningResolver
		// committed gives the executed block behind the committed round. Native seal time
		// comes from that block, rather than the QC voting for its successor.
		committed CommittedLookup
		// gate admits signing in an epoch; nil admits every epoch the signing resolver knows (the legacy behaviour).
		gate       ActivationGate
		members    MembershipGate
		parentTime func(uint64) (uint64, error)
		now        func() uint64
		utb        UTBSource
		utbFinal   UTBFinalSource
		// fence refuses every signature while the manager switches epoch in process, and every signature of an epoch below the one it
		// switched into (#1086); nil signs as before
		fence func(epoch uint64) error
		// voting is the checkpoint-voting gate of a checkpoint-started root (nil for every other root): every signing path passes it
		voting *votingGate
	}

	// ActivationGate is the verified history's signer admission (q3active.Runtime). It refuses an epoch the history does not hold
	// and an activated epoch whose installation is not complete, so the module signs nothing under a half-installed activation.
	ActivationGate interface {
		Admit(epoch uint64) error
	}

	// MembershipGate is the authenticated committee of an epoch as the module's own node sees it: Member returns nil exactly when this node
	// is a root validator of the epoch, and ErrNotAMember otherwise (including an epoch it does not know: it fails closed).
	MembershipGate interface {
		Member(epoch uint64) error
	}

	// SigningResolver is the authenticated per-epoch signing configuration (trustbase.TrustBaseStore).
	SigningResolver interface {
		SigningConfig(epoch uint64) (votesig.Config, error)
	}

	// CommittedBlockInfo is what a committing scheme 2 vote takes from the executed block of the committed round.
	CommittedBlockInfo struct {
		Epoch     uint64
		RootHash  []byte
		Timestamp uint64
	}
	CommittedLookup func(round uint64) (CommittedBlockInfo, error)

	// DecisionStorage persists the one signing decision per (kind, epoch, round) together with the complete signed message
	// (vote or timeout, with its HighQC and signatures) in one transaction. RecordSignedDecision is idempotent for the same
	// statement and returns storage.ErrDecisionConflict for a different one. Every record call returns the message recorded for the
	// statement: the one given when the decision is new, else the one first recorded, which may differ in what the statement does not sign.
	DecisionStorage interface {
		SignedDecision(kind storage.DecisionKind, epoch, round uint64) (statement, message []byte, err error)
		RecordSignedDecision(kind storage.DecisionKind, epoch, round uint64, statement, message []byte) (recorded []byte, err error)
	}

	// DecisionMarks are the marks a new signed decision raises: the round signed in, and for a vote the QC round and the certificate the vote
	// locks on (nil when the block has none, as an epoch's first block).
	DecisionMarks struct {
		Voted, QCRound uint64
		Lock           *drctypes.QuorumCert
	}

	// MarkedDecisionStorage records a new signed decision and the marks it raises with one durable write, so a decision costs one write
	// instead of one per mark. A store without it gets the decision and each mark written in turn, the decision first.
	MarkedDecisionStorage interface {
		RecordSignedDecisionMarked(kind storage.DecisionKind, epoch, round uint64, statement, message []byte, marks DecisionMarks) (recorded []byte, err error)
	}

	// RoundsDecisionStorage records a new signed decision, the voting rounds it raises and its message as the node's last vote with one
	// durable write (storage.BoltDB.RecordSignedDecisionWithRounds). A store without it gets the decision and the rounds written in turn, the
	// decision first, and the last vote when the message is sent.
	RoundsDecisionStorage interface {
		RecordSignedDecisionWithRounds(kind storage.DecisionKind, epoch, round uint64, statement, message []byte, qcRound, votedRound uint64) (recorded []byte, err error)
	}

	ProposalStorage interface {
		ReadProposalRecord() (storage.ProposalRecord, error)
		ReserveProposal(storage.ProposalRecord) error
	}

	// UTBSource resolves the committed round of a committing vote to the unsigned successor trust-base entry (types.RootTrustBaseV2.SigBytes) the
	// committed state implies, or nil when that state holds no outgoing handoff of the epoch. It is derived only from the locally executed block and
	// the locally validated handoff body, never from what the proposal or the QC says; an error (the executed state or the body is not available)
	// means no vote.
	UTBSource func(committed *drctypes.RoundInfo, epoch uint64) ([]byte, error)

	// UTBFinalSource is the source of an epoch configured with Config.UTBFinal: the unsigned successor entry a vote for block endorses because the block's
	// own justification proves the outgoing handoff final, or nil when it does not (the vote that first commits the handoff included). An error means no vote.
	UTBFinalSource func(block *drctypes.BlockData) ([]byte, error)

	SafetyOption func(*SafetyModule)

	Signable interface {
		Sign(s crypto.Signer) error
	}

	// Persistent storage for SafetyModule state
	SafetyStorage = interface {
		GetHighestVotedRound() (uint64, error)
		SetHighestVotedRound(uint64) error
		GetHighestQcRound() (uint64, error)
		SetHighestQcRound(qcRound, votedRound uint64) error
	}
)

// ruleError is a refusal by one of the voting or timeout rules: its text is the rule's own message and it matches the
// rule's sentinel with errors.Is.
type ruleError struct {
	msg  string
	rule error
}

func (e *ruleError) Error() string        { return e.msg }
func (e *ruleError) Is(target error) bool { return target == e.rule }

func isConsecutive(blockRound, round uint64) bool {
	return round+1 == blockRound
}

// WithDomainBoundSigning lets the module sign the scheme 2 statements in epochs whose authenticated configuration says so.
func WithDomainBoundSigning(r SigningResolver, committed CommittedLookup) SafetyOption {
	return func(s *SafetyModule) { s.signing, s.committed = r, committed }
}

// WithUTB gives the module the source of the successor entry it endorses in a committing vote of an epoch configured with Config.UTB.
func WithUTB(src UTBSource) SafetyOption { return func(s *SafetyModule) { s.utb = src } }

// WithUTBFinal gives the module the source of the successor entry it endorses in an epoch configured with Config.UTBFinal (#1493).
func WithUTBFinal(src UTBFinalSource) SafetyOption { return func(s *SafetyModule) { s.utbFinal = src } }

// utbEntry is the unsigned successor entry a vote for block must endorse, by the rule of the epoch: with Config.UTBFinal the entry of the handoff the
// block's justification proves final, otherwise the entry of the handoff the vote itself commits; nil when there is none. It is called only in an epoch
// configured with Config.UTB, and it is the one decision of the live and the recovery path.
func (s *SafetyModule) utbEntry(cfg votesig.Config, block *drctypes.BlockData) ([]byte, error) {
	if cfg.UTBFinal {
		if s.utbFinal == nil {
			return nil, ErrNoUTBSource
		}
		unsigned, err := s.utbFinal(block)
		if err != nil {
			return nil, fmt.Errorf("%w: round %d: %w", ErrNotSafeToVote, block.Round, err)
		}
		return unsigned, nil
	}
	committed := s.isCommitCandidate(block)
	if committed == nil {
		return nil, nil
	}
	if s.utb == nil {
		return nil, ErrNoUTBSource
	}
	unsigned, err := s.utb(committed, block.Epoch)
	if err != nil {
		return nil, fmt.Errorf("%w: round %d: %w", ErrNotSafeToVote, committed.RoundNumber, err)
	}
	return unsigned, nil
}

// CommittingEntryReady reports whether a vote for block could be made as far as its successor trust-base entry goes: in a UTB epoch, a
// vote that endorses the entry needs it derivable from the executed state (the successor body retained, #1381). It reads only; a vote that
// endorses nothing, or an epoch without UTB, is ready.
func (s *SafetyModule) CommittingEntryReady(block *drctypes.BlockData) error {
	if block == nil || (block.Qc == nil && block.Anchor == nil) {
		return nil // the vote refuses it itself
	}
	cfg, err := s.config(block.Epoch)
	if err != nil || !cfg.UTB {
		return nil // the vote reports a configuration error itself
	}
	_, err = s.utbEntry(cfg, block)
	return err
}

// ErrNotAMember is returned by every signing path of a root that the epoch's committee does not name: a joiner before its activation, or
// a validator after its removal. Such a node is a FOLLOWER. It verifies history, catches up and stages, but it signs no vote, timeout,
// proposal or request, and nothing it could sign would be counted; the refusal is local and derived from the authenticated trust base,
// never from a flag, so no start-up option can make a non-member sign.
var ErrNotAMember = errors.New("this root is not a member of the epoch's committee: it follows and signs nothing")

// WithMembership makes every signing decision of the module wait for this node's membership of the epoch it signs for.
func WithMembership(g MembershipGate) SafetyOption {
	return func(s *SafetyModule) { s.members = g }
}

func (s *SafetyModule) member(epoch uint64) error {
	if _, disabled := s.signer.(checkpointFollowerSigner); disabled {
		return ErrCheckpointSigningDisabled
	}
	if s.voting != nil {
		// the gate checks the installed roster itself, with the exact key, before anything else of the module is consulted
		return s.voting.admitVote(epoch)
	}
	if _, custody := s.signer.(*custodySigner); custody {
		return ErrCheckpointVotingClosed // a custody signer without its gate is a wiring fault: fail closed
	}
	if s.members == nil {
		return nil
	}
	return s.members.Member(epoch)
}

// withVotingGate puts the checkpoint-voting gate in front of every signature the module makes.
func withVotingGate(g *votingGate) SafetyOption {
	return func(s *SafetyModule) { s.voting = g }
}

// WithSigningFence puts the manager's in-process epoch switch in front of every signature the module makes (#1086): a vote, a timeout
// and a proposal or forwarded request alike.
func WithSigningFence(f func(epoch uint64) error) SafetyOption {
	return func(s *SafetyModule) { s.fence = f }
}

// fenced is the switch fence and then the membership of the epoch: every signing path asks it first.
func (s *SafetyModule) fenced(epoch uint64) error {
	if s.fence != nil {
		if err := s.fence(epoch); err != nil {
			return err
		}
	}
	return s.member(epoch)
}

// WithActivationGate makes every signing decision of the module wait for the verified history's admission of its epoch. With a gate
// the module also refuses to fall back to a legacy configuration when it has no signing resolver: absent history is an error.
func WithActivationGate(g ActivationGate) SafetyOption {
	return func(s *SafetyModule) { s.gate = g }
}

// BoundTo reports whether the module's activation gate is the given authority (a q3active.Runtime), which is how the install
// journal knows the module cannot sign outside the verified history.
func (s *SafetyModule) BoundTo(authority any) bool {
	g, ok := authority.(ActivationGate)
	return ok && s.gate == g
}

func NewSafetyModule(network types.NetworkID, id string, signer crypto.Signer, db SafetyStorage, opts ...SafetyOption) (*SafetyModule, error) {
	m := &SafetyModule{network: network, peerID: id, signer: signer, storage: db, now: types.NewTimestamp}
	if _, disabled := signer.(checkpointFollowerSigner); !disabled {
		ver, err := signer.Verifier()
		if err != nil {
			return nil, fmt.Errorf("invalid root validator signing key: %w", err)
		}
		m.verifier = ver
	}
	for _, o := range opts {
		o(m)
	}
	return m, nil
}

// config is the signing configuration of the epoch; without a resolver everything is legacy.
func (s *SafetyModule) config(epoch uint64) (votesig.Config, error) {
	if s.gate != nil {
		if err := s.gate.Admit(epoch); err != nil {
			return votesig.Config{}, fmt.Errorf("epoch %d is not admitted for signing: %w", epoch, err)
		}
		if s.signing == nil {
			return votesig.Config{}, fmt.Errorf("%w: epoch %d", ErrNoSigningHistory, epoch)
		}
	}
	if s.signing == nil {
		return votesig.Config{Scheme: votesig.SchemeLegacy}, nil
	}
	return s.signing.SigningConfig(epoch)
}

func (s *SafetyModule) decisions() (DecisionStorage, error) {
	d, ok := s.storage.(DecisionStorage)
	if !ok {
		return nil, ErrNoDecisionStore
	}
	return d, nil
}

func (s *SafetyModule) isSafeToVote(block *drctypes.BlockData, lastRoundTC *drctypes.TimeoutCert) error {
	if block == nil {
		return fmt.Errorf("block is nil")
	}
	blockRound := block.Round
	// never vote for the same round twice
	hvr, err := s.storage.GetHighestVotedRound()
	if err != nil {
		return fmt.Errorf("reading highest voted round: %w", err)
	}
	if blockRound <= hvr {
		return fmt.Errorf("%w %d, last voted round %d", ErrAlreadyVotedForRound, blockRound, hvr)
	}
	qcRound := block.GetParentRound()
	// normal case, block is extended from last QC
	if lastRoundTC == nil {
		if !isConsecutive(blockRound, qcRound) {
			return &ruleError{fmt.Sprintf("block round %d does not extend from block qc round %d", blockRound, qcRound), ErrBlockNotExtendingQC}
		}
		// all is fine
		return nil
	}
	// previous round was timeout, block is extended from TC
	tcRound := lastRoundTC.GetRound()
	tcHqcRound := lastRoundTC.GetHqcRound()
	if !isConsecutive(blockRound, tcRound) {
		return fmt.Errorf("block round %d does not extend timeout certificate round %d",
			blockRound, tcRound)
	}
	if qcRound < tcHqcRound {
		return fmt.Errorf("block qc round %d is smaller than timeout certificate highest qc round %d",
			qcRound, tcHqcRound)
	}
	return nil
}

func (s *SafetyModule) constructCommitInfo(block *drctypes.BlockData, voteInfoHash []byte) *types.UnicitySeal {
	committedRound := s.isCommitCandidate(block)
	if committedRound == nil {
		return &types.UnicitySeal{Version: 1, PreviousHash: voteInfoHash}
	}
	return &types.UnicitySeal{
		Version:              1,
		NetworkID:            s.network,
		PreviousHash:         voteInfoHash,
		RootChainRoundNumber: committedRound.RoundNumber,
		Epoch:                committedRound.Epoch,
		Timestamp:            committedRound.Timestamp,
		Hash:                 committedRound.CurrentRootHash,
	}
}

// WithParentTimestamp binds live voting to the locally executed parent, including
// historical scheme 2 QCs which carry no timestamp. The lookup follows store replacement.
func WithParentTimestamp(lookup func(uint64) (uint64, error)) SafetyOption {
	return func(s *SafetyModule) { s.parentTime = lookup }
}

// proposalTimestamp is the seal time a proposer proposes: its wall clock, never below the earliest time the parent allows
// (storage.ExecutedBlock.EarliestChildTime), which is the parent's own except at the start of an epoch. UC seal times are whole seconds and
// non-decreasing, so several rounds may share a second; a strictly increasing rule would force rounds shorter than a second to run the
// seal time ahead of the wall clock until every voter's skew bound refused the proposal.
func proposalTimestamp(now, earliest uint64) uint64 {
	return max(now, earliest)
}

// validateVoteTimestamp is only for live voting, never certified history verification.
func (s *SafetyModule) validateVoteTimestamp(block *drctypes.BlockData) error {
	var parent uint64
	if s.parentTime != nil {
		var err error
		parent, err = s.parentTime(block.GetParentRound())
		if err != nil {
			return fmt.Errorf("%w: %w", ErrTimestampParentUnavailable, err)
		}
	} else if block.Qc != nil && block.Qc.VoteInfo != nil && block.Qc.Scheme != votesig.SchemeDomainBound {
		parent = block.Qc.VoteInfo.Timestamp
	} else {
		return ErrTimestampParentUnavailable
	}
	// Non-decreasing: equal to the parent is valid (see proposalTimestamp); only a decrease is refused.
	if block.Timestamp < parent {
		return ErrTimestampNotIncreasing
	}
	now := s.now()
	// Subtract only after comparison, avoiding overflow at either end of uint64.
	if block.Timestamp > now && block.Timestamp-now > uint64(MaxClockSkew.Seconds()) {
		return ErrTimestampTooFarAhead
	}
	return nil
}

// voteChecks is everything a vote decision needs before anything is written or signed: the block has to be there, name a parent or an anchor,
// be of this root's epoch, carry a timestamp that follows its parent, resolve an admitted signing configuration for its epoch, and — with a
// UTB scheme — derive the entry the vote would carry. The durable decisions this root already made are read by isSafeToVote, which the
// decision adds; the signing fence is s.signer, which only the vote itself touches. MakeVote and WouldVote share this, so a check cannot be
// present in one and missing from the other.
func (s *SafetyModule) voteChecks(block *drctypes.BlockData, cast bool, name string) (votesig.Config, []byte, error) {
	if block == nil {
		return votesig.Config{}, nil, fmt.Errorf("block is nil")
	}
	// The switch fence and the membership gate say whether this root may sign, and the decision is not the signature: a root that may not
	// sign still decides, and WouldVote asks for that decision. They therefore stop a vote, never the checks a vote runs.
	//
	// A checkpoint-started root — without signer custody, or with it and its voting gate — may not be a committee member yet (verifying its
	// membership with its exact key is the gate's precondition for voting at all), so a membership check would end the dry run before the
	// shared checks — the safety rule and the durable decision — which is exactly what that work has to compare against an incumbent. Its
	// cast passes the gate (member), which checks the roster itself. Any other root's dry run keeps the gate: a vote it would not be named in
	// is no vote either.
	_, follower := s.signer.(checkpointFollowerSigner)
	follower = follower || s.voting != nil
	if cast {
		if s.fence != nil {
			if err := s.fence(block.Epoch); err != nil {
				return votesig.Config{}, nil, err
			}
		}
		if err := s.member(block.Epoch); err != nil {
			return votesig.Config{}, nil, err
		}
	} else if !follower && s.members != nil {
		if err := s.members.Member(block.Epoch); err != nil {
			return votesig.Config{}, nil, err
		}
	}
	// The overall validity of the block must be checked prior to calling this method
	// However since we are de-referencing QC make sure it is not nil
	if block.Qc == nil && block.Anchor == nil {
		return votesig.Config{}, nil, fmt.Errorf("%s, block is missing quorum certificate", name)
	}
	if err := s.validateVoteTimestamp(block); err != nil {
		return votesig.Config{}, nil, fmt.Errorf("%w: %w", ErrNotSafeToVote, err)
	}
	cfg, err := s.config(block.Epoch)
	if err != nil {
		return votesig.Config{}, nil, fmt.Errorf("signing configuration of epoch %d: %w", block.Epoch, err)
	}
	var unsigned []byte
	if cfg.UTB {
		if unsigned, err = s.utbEntry(cfg, block); err != nil {
			return votesig.Config{}, nil, err
		}
	}
	return cfg, unsigned, nil
}

func (s *SafetyModule) MakeVote(block *drctypes.BlockData, execStateID []byte, highQC *drctypes.QuorumCert, lastRoundTC *drctypes.TimeoutCert) (*abdrc.VoteMsg, error) {
	return s.vote(block, execStateID, highQC, lastRoundTC, true)
}

// vote is the one decision-and-cast path: every check, the durable decision this root already recorded, the safety rule, and — only when
// asked to cast — the record, the round bookkeeping and the signature. WouldVote asks without casting, so the two cannot disagree about a
// stored vote or skip a check the other runs.
func (s *SafetyModule) vote(block *drctypes.BlockData, execStateID []byte, highQC *drctypes.QuorumCert, lastRoundTC *drctypes.TimeoutCert, cast bool) (*abdrc.VoteMsg, error) {
	cfg, unsigned, err := s.voteChecks(block, cast, "make vote error")
	if err != nil {
		return nil, err
	}
	if cast {
		s.stageRoundTC(lastRoundTC)
	}
	qcRound := block.GetParentRound()
	votingRound := block.Round
	if cfg.Scheme == votesig.SchemeDomainBound {
		return s.makeVoteDomainBound(cfg, block, execStateID, highQC, lastRoundTC, unsigned, cast)
	}
	if cfg.UTB {
		return s.makeVoteLegacyUTB(cfg, block, execStateID, highQC, lastRoundTC, unsigned, cast)
	}
	if err := s.isSafeToVote(block, lastRoundTC); err != nil {
		return nil, fmt.Errorf("%w, %w", ErrNotSafeToVote, err)
	}
	if !cast {
		return nil, nil
	}
	if err := s.storage.SetHighestQcRound(qcRound, votingRound); err != nil {
		return nil, uncertainWrite("persisting voting rounds", err)
	}

	// create vote info
	voteInfo := &drctypes.RoundInfo{
		RoundNumber:       block.Round,
		Epoch:             block.Epoch,
		Timestamp:         block.Timestamp,
		ParentRoundNumber: qcRound,
		CurrentRootHash:   execStateID,
	}
	h, err := voteInfo.Hash(gocrypto.SHA256)
	if err != nil {
		return nil, fmt.Errorf("failed to hash vote info: %w", err)
	}
	// Create ledger commit info, the signed part of vote
	ledgerCommitInfo := s.constructCommitInfo(block, h)
	voteMsg := &abdrc.VoteMsg{
		VoteInfo:         voteInfo,
		LedgerCommitInfo: ledgerCommitInfo,
		HighQc:           highQC,
		Anchor:           block.Anchor,
		Author:           s.peerID,
	}
	// signs commit info hash
	if err := voteMsg.Sign(s.signer); err != nil {
		return nil, err
	}
	return voteMsg, nil
}

// WouldVote runs the checks a vote for this block would run, without recording a decision, advancing the voting rounds or signing
// anything: the vote decision a root that may not sign still makes, computed but never cast (PR 2 of the checkpoint voting design). It
// reports the refusal a vote would meet, including one that only follows from what this root already voted; it is no signing path and
// grants no vote.
func (s *SafetyModule) WouldVote(block *drctypes.BlockData, execStateID []byte, highQC *drctypes.QuorumCert, lastRoundTC *drctypes.TimeoutCert) error {
	// The decision MakeVote makes, computed with the same inputs and read from the same durable record: a stored vote is answered exactly as
	// MakeVote answers it (accepted when the statement matches, refused when it does not), and nothing is recorded, advanced or signed.
	_, err := s.vote(block, execStateID, highQC, lastRoundTC, false)
	return err
}

// stageRoundTC has the store keep the certificate the round was entered by, with the signature that follows.
func (s *SafetyModule) stageRoundTC(tc *drctypes.TimeoutCert) {
	if store, ok := s.storage.(storage.RoundCertStore); ok {
		store.StageRoundTC(tc)
	}
}

func (s *SafetyModule) SignTimeout(tmoVote *abdrc.TimeoutMsg, lastRoundTC *drctypes.TimeoutCert) error {
	if tmoVote != nil && tmoVote.Timeout != nil { // a root the epoch does not name refuses before anything else is looked at
		if err := s.fenced(tmoVote.Timeout.Epoch); err != nil {
			return err
		}
	}
	if err := tmoVote.IsValid(); err != nil {
		return fmt.Errorf("timeout message not valid, %w", err)
	}
	cfg, err := s.config(tmoVote.Timeout.Epoch)
	if err != nil {
		return fmt.Errorf("signing configuration of epoch %d: %w", tmoVote.Timeout.Epoch, err)
	}
	s.stageRoundTC(lastRoundTC)
	if cfg.Scheme == votesig.SchemeDomainBound {
		return s.signTimeoutDomainBound(cfg, tmoVote, lastRoundTC)
	}
	qcRound := tmoVote.Timeout.GetHqcRound()
	round := tmoVote.GetRound()
	if err := s.isSafeToTimeout(round, qcRound, lastRoundTC); err != nil {
		return fmt.Errorf("%w, %w", ErrNotSafeToTimeout, err)
	}
	// stop voting for this round, all other request to sign a normal vote for this round will be rejected
	if err := s.storage.SetHighestVotedRound(round); err != nil {
		return fmt.Errorf("storing voted round: %w", err)
	}
	// Sign timeout
	return tmoVote.Sign(s.signer)
}

// ordinarySigner is only for reserved proposals, atomic votes and timeouts,
// and verified shard forwards. Never change the signer shared with operator calls.
func (s *SafetyModule) ordinarySigner() crypto.Signer {
	if c, ok := s.signer.(*custodySigner); ok && s.voting != nil && c.journal == s.voting.journal {
		return s.voting.signer(ordinaryConsensus)
	}
	return s.signer
}

func (s *SafetyModule) admitMessage(epoch uint64) error {
	if err := s.fenced(epoch); err != nil {
		return err
	}
	if s.gate != nil {
		if err := s.gate.Admit(epoch); err != nil {
			return fmt.Errorf("epoch %d is not admitted for signing: %w", epoch, err)
		}
	}
	return nil
}

// signRetained admits only a verified shard proof while application is pending.
// An unresolved view leaves the request on the usual strict signing path.
func (s *SafetyModule) signRetained(epoch uint64, msg *abdrc.IrChangeReqMsg, verdict retainedVerdict) error {
	if verdict != retainedValid {
		return s.Sign(epoch, msg)
	}
	if err := s.admitMessage(epoch); err != nil {
		return err
	}
	return msg.Sign(s.ordinarySigner())
}

// Sign reserves a proposal's signing slot before using the key. Other
// messages use the shared signer and require applied duties.
func (s *SafetyModule) Sign(epoch uint64, msg Signable) error {
	if err := s.admitMessage(epoch); err != nil {
		return err
	}
	if proposal, ok := msg.(*abdrc.ProposalMsg); ok {
		if proposal == nil || proposal.Block == nil || proposal.Block.Epoch != epoch {
			return fmt.Errorf("proposal does not name signing epoch %d", epoch)
		}
		store, ok := s.storage.(ProposalStorage)
		if !ok {
			return ErrNoProposalStore
		}
		return proposal.Sign(reservedProposalSigner{s.ordinarySigner(), store, epoch, proposal.Block.Round})
	}
	return msg.Sign(s.signer)
}

func (s *SafetyModule) proposalRecord() (storage.ProposalRecord, error) {
	store, ok := s.storage.(ProposalStorage)
	if !ok {
		return storage.ProposalRecord{}, ErrNoProposalStore
	}
	return store.ReadProposalRecord()
}

// reservedProposalSigner keeps the wire validation and hash in ProposalMsg.Sign.
// It acquires the one durable reservation before calling the key.
type reservedProposalSigner struct {
	crypto.Signer
	store        ProposalStorage
	epoch, round uint64
}

func (s reservedProposalSigner) SignHash(hash []byte) ([]byte, error) {
	if len(hash) != gocrypto.SHA256.Size() {
		return nil, errors.New("proposal signing hash has the wrong length")
	}
	record := storage.ProposalRecord{Epoch: s.epoch, Round: s.round, Hash: [32]byte(hash)}
	if err := s.store.ReserveProposal(record); err != nil {
		return nil, fmt.Errorf("reserving proposal: %w", err)
	}
	return s.Signer.SignHash(hash)
}

func (s *SafetyModule) isSafeToTimeout(round, tmoHighQCRound uint64, lastRoundTC *drctypes.TimeoutCert) error {
	hqc, err := s.storage.GetHighestQcRound()
	if err != nil {
		return fmt.Errorf("reading highest QC round: %w", err)
	}
	if tmoHighQCRound < hqc {
		// respect highest qc round
		return &ruleError{fmt.Sprintf("timeout high qc round %d is smaller than highest qc round %d seen", tmoHighQCRound, hqc), ErrHighQcRoundTooLow}
	}
	if round <= tmoHighQCRound {
		return fmt.Errorf("timeout round %v is in the past, timeout msg high qc is for round %v",
			round, tmoHighQCRound)
	}
	hvr, err := s.storage.GetHighestVotedRound()
	if err != nil {
		return fmt.Errorf("reading highest voted round: %w", err)
	}
	if round < hvr {
		// don’t time out in a past round
		return fmt.Errorf("timeout round %d is in the past, already signed vote for round %d", round, hvr)
	}
	var tcRound uint64 = 0
	if lastRoundTC != nil {
		tcRound = lastRoundTC.GetRound()
	}
	// timeout round must follow either last qc or tc
	if !isConsecutive(round, tmoHighQCRound) && !isConsecutive(round, tcRound) {
		return fmt.Errorf("round %v does not follow last qc round %v or tc round %v",
			round, tmoHighQCRound, tcRound)
	}
	return nil
}

// isCommitCandidate - returns committed round info if commit criteria is valid
func (s *SafetyModule) isCommitCandidate(block *drctypes.BlockData) *drctypes.RoundInfo {
	if block.Qc == nil || block.Anchor != nil {
		return nil
	}
	// consecutive successful round commits previous round
	if isConsecutive(block.Round, block.Qc.VoteInfo.RoundNumber) {
		return block.Qc.VoteInfo
	}
	return nil
}

// makeVoteDomainBound makes a scheme 2 vote the way Diem/Aptos SafetyRules do. Both signatures are made first, in memory, and
// the statement (PV and, for a committing vote, the native seal bytes) is recorded durably together with the COMPLETE signed
// vote, HighQC and anchor included, in one transaction before the vote is returned. Nothing signed leaves the node before it is
// on disk, so a crash earlier leaves no decision and a retry is free; a crash later, or a restart, finds the decision and
// returns the recorded message itself, never a re-signed one. A different statement for the same (epoch, round) is refused
// with ErrDecisionConflict.
func (s *SafetyModule) makeVoteDomainBound(cfg votesig.Config, block *drctypes.BlockData, execStateID []byte, highQC *drctypes.QuorumCert, lastRoundTC *drctypes.TimeoutCert, unsigned []byte, cast bool) (*abdrc.VoteMsg, error) {
	decisions, err := s.decisions()
	if err != nil {
		return nil, err
	}
	qcRound := block.GetParentRound()
	info := &drctypes.RoundInfo{Version: 1, RoundNumber: block.Round, Epoch: block.Epoch, ParentRoundNumber: qcRound, CurrentRootHash: execStateID, Timestamp: block.Timestamp}
	vi := votesig.VoteInfo{Epoch: info.Epoch, Round: info.RoundNumber, Parent: qcRound, Timestamp: info.Timestamp}
	copy(vi.Exec[:], execStateID)
	vh, err := cfg.VoteInfoHash(vi)
	if err != nil {
		return nil, err
	}
	seal, err := s.constructCommitInfoDomainBound(block, vh[:])
	if err != nil {
		return nil, err
	}
	statement, err := abdrc.VoteDecisionStatement(cfg, info, seal, unsigned)
	if err != nil {
		return nil, err
	}
	existing, stored, err := decisions.SignedDecision(storage.DecisionVote, block.Epoch, block.Round)
	if err != nil {
		return nil, fmt.Errorf("reading signing decision: %w", err)
	}
	if existing != nil {
		// a retry after a restart or a crash before the vote was sent: only the recorded statement, as the recorded message
		if !bytes.Equal(existing, statement) {
			return nil, fmt.Errorf("not safe to vote, %w: epoch %d round %d", storage.ErrDecisionConflict, block.Epoch, block.Round)
		}
		var voteMsg abdrc.VoteMsg
		if err := types.Cbor.Unmarshal(stored, &voteMsg); err != nil {
			return nil, fmt.Errorf("%w: vote epoch %d round %d: %w", ErrStoredMessage, block.Epoch, block.Round, err)
		}
		if voteMsg.VoteInfo == nil || voteMsg.VoteInfo.Epoch != block.Epoch || voteMsg.VoteInfo.RoundNumber != block.Round || voteMsg.Author != s.peerID {
			return nil, fmt.Errorf("%w: vote epoch %d round %d", ErrStoredMessage, block.Epoch, block.Round)
		}
		if !cast {
			return nil, nil
		}
		if err := s.storage.SetHighestQcRound(qcRound, block.Round); err != nil {
			return nil, uncertainWrite("persisting voting rounds", err)
		}
		return &voteMsg, nil
	}
	safeToVote := func() error {
		if err := s.isSafeToVote(block, lastRoundTC); err != nil {
			return fmt.Errorf("%w, %w", ErrNotSafeToVote, err)
		}
		return nil
	}
	if d, admit, ok := s.journalDecider(); ok && cast && unsigned == nil {
		// a signer in custody: the journal signs and records the vote and its marks in one transaction, the rule checked under the store's mutex
		unsignedVote := &abdrc.VoteMsg{VoteInfo: info, LedgerCommitInfo: seal, HighQc: highQC, Anchor: block.Anchor, Author: s.peerID}
		recorded, err := d.decideVote(safeToVote, admit, signerjournal.VoteInput{Config: cfg, Vote: unsignedVote, Lock: block.Qc})
		if err != nil {
			return nil, journalRefusal(err, ErrNotSafeToVote)
		}
		return s.recordedVote(nil, nil, recorded, block)
	}
	if err := safeToVote(); err != nil {
		return nil, err
	}
	if !cast {
		return nil, nil
	}
	voteMsg := &abdrc.VoteMsg{VoteInfo: info, LedgerCommitInfo: seal, HighQc: highQC, Anchor: block.Anchor, Author: s.peerID}
	if err := voteMsg.SignDomainBound(s.signer, cfg); err != nil {
		return nil, err
	}
	if err := s.endorse(voteMsg, cfg, unsigned); err != nil {
		return nil, err
	}
	message, err := types.Cbor.Marshal(voteMsg)
	if err != nil {
		return nil, fmt.Errorf("encoding signed vote: %w", err)
	}
	recorded, err := s.recordDecision(decisions, storage.DecisionVote, block.Epoch, block.Round, statement, message,
		DecisionMarks{Voted: block.Round, QCRound: qcRound, Lock: block.Qc})
	if err != nil {
		return nil, err
	}
	return s.recordedVote(voteMsg, message, recorded, block)
}

// endorse puts the vote of a UTB epoch in the epoch's envelope and, when the vote endorses the successor entry (unsigned is not nil), adds the voter's own
// signature over the unsigned successor entry (scheme 1: a second signature next to the one over the seal bytes; scheme 2: a third, independent of
// the vote and seal signatures, over the same bytes).
func (s *SafetyModule) endorse(v *abdrc.VoteMsg, cfg votesig.Config, unsigned []byte) error {
	if !cfg.UTB {
		return nil
	}
	if unsigned == nil {
		v.Envelope = cfg.Envelope()
		return nil
	}
	return v.SignUTB(s.signer, unsigned, cfg.Envelope())
}

// makeVoteLegacyUTB is the scheme 1 vote of an epoch configured with Config.UTB. Its statement (the native seal bytes and the endorsed entry) is
// recorded durably with the complete signed vote before the vote is returned, exactly as a scheme 2 vote is, so a restart returns the recorded
// message and a different endorsement for the same (epoch, round) is refused. Scheme 1 votes of other epochs keep their unchanged path.
func (s *SafetyModule) makeVoteLegacyUTB(cfg votesig.Config, block *drctypes.BlockData, execStateID []byte, highQC *drctypes.QuorumCert, lastRoundTC *drctypes.TimeoutCert, unsigned []byte, cast bool) (*abdrc.VoteMsg, error) {
	decisions, err := s.decisions()
	if err != nil {
		return nil, err
	}
	qcRound := block.GetParentRound()
	voteInfo := &drctypes.RoundInfo{RoundNumber: block.Round, Epoch: block.Epoch, Timestamp: block.Timestamp, ParentRoundNumber: qcRound, CurrentRootHash: execStateID}
	h, err := voteInfo.Hash(gocrypto.SHA256)
	if err != nil {
		return nil, fmt.Errorf("failed to hash vote info: %w", err)
	}
	seal := s.constructCommitInfo(block, h)
	sealBytes, err := seal.SigBytes()
	if err != nil {
		return nil, fmt.Errorf("failed to marshal unicity seal: %w", err)
	}
	statement, err := types.Cbor.Marshal([][]byte{sealBytes, unsigned})
	if err != nil {
		return nil, fmt.Errorf("encoding vote statement: %w", err)
	}
	existing, stored, err := decisions.SignedDecision(storage.DecisionVote, block.Epoch, block.Round)
	if err != nil {
		return nil, fmt.Errorf("reading signing decision: %w", err)
	}
	if existing != nil {
		if !bytes.Equal(existing, statement) {
			return nil, fmt.Errorf("not safe to vote, %w: epoch %d round %d", storage.ErrDecisionConflict, block.Epoch, block.Round)
		}
		var voteMsg abdrc.VoteMsg
		if err := types.Cbor.Unmarshal(stored, &voteMsg); err != nil {
			return nil, fmt.Errorf("%w: vote epoch %d round %d: %w", ErrStoredMessage, block.Epoch, block.Round, err)
		}
		if voteMsg.VoteInfo == nil || voteMsg.VoteInfo.Epoch != block.Epoch || voteMsg.VoteInfo.RoundNumber != block.Round || voteMsg.Author != s.peerID {
			return nil, fmt.Errorf("%w: vote epoch %d round %d", ErrStoredMessage, block.Epoch, block.Round)
		}
		if !cast {
			return nil, nil
		}
		if err := s.storage.SetHighestQcRound(qcRound, block.Round); err != nil {
			return nil, uncertainWrite("persisting voting rounds", err)
		}
		return &voteMsg, nil
	}
	if err := s.isSafeToVote(block, lastRoundTC); err != nil {
		return nil, fmt.Errorf("%w, %w", ErrNotSafeToVote, err)
	}
	if !cast {
		return nil, nil
	}
	voteMsg := &abdrc.VoteMsg{VoteInfo: voteInfo, LedgerCommitInfo: seal, HighQc: highQC, Anchor: block.Anchor, Author: s.peerID}
	if err := voteMsg.Sign(s.signer); err != nil {
		return nil, err
	}
	if err := s.endorse(voteMsg, cfg, unsigned); err != nil {
		return nil, err
	}
	message, err := types.Cbor.Marshal(voteMsg)
	if err != nil {
		return nil, fmt.Errorf("encoding signed vote: %w", err)
	}
	recorded, err := s.recordDecision(decisions, storage.DecisionVote, block.Epoch, block.Round, statement, message,
		DecisionMarks{Voted: block.Round, QCRound: qcRound, Lock: block.Qc})
	if err != nil {
		return nil, err
	}
	return s.recordedVote(voteMsg, message, recorded, block)
}

// constructCommitInfoDomainBound is constructCommitInfo for scheme 2: the committed block is the locally executed one, whose
// epoch and state must be those of the committed round, and the seal timestamp is its timestamp.
func (s *SafetyModule) constructCommitInfoDomainBound(block *drctypes.BlockData, voteInfoHash []byte) (*types.UnicitySeal, error) {
	committedRound := s.isCommitCandidate(block)
	if committedRound == nil {
		return &types.UnicitySeal{Version: 1, PreviousHash: voteInfoHash}, nil
	}
	if s.committed == nil {
		return nil, fmt.Errorf("%w: no executed block source", ErrCommittedBlock)
	}
	executed, err := s.committed(committedRound.RoundNumber)
	if err != nil {
		return nil, fmt.Errorf("%w: round %d: %w", ErrCommittedBlock, committedRound.RoundNumber, err)
	}
	if executed.Epoch != committedRound.Epoch || !bytes.Equal(executed.RootHash, committedRound.CurrentRootHash) {
		return nil, fmt.Errorf("%w: round %d", ErrCommittedBlock, committedRound.RoundNumber)
	}
	return &types.UnicitySeal{
		Version:              1,
		NetworkID:            s.network,
		PreviousHash:         voteInfoHash,
		RootChainRoundNumber: committedRound.RoundNumber,
		Epoch:                committedRound.Epoch,
		Timestamp:            executed.Timestamp,
		Hash:                 committedRound.CurrentRootHash,
	}, nil
}

// signTimeoutDomainBound signs PT with the same rule as the vote: the signature is made in memory, then PT and the complete
// signed timeout (HighQC and last TC included) are recorded in one transaction, and only then is the message returned. A
// recorded decision for the same statement hands back the recorded message; a different statement is refused.
func (s *SafetyModule) signTimeoutDomainBound(cfg votesig.Config, tmoVote *abdrc.TimeoutMsg, lastRoundTC *drctypes.TimeoutCert) error {
	decisions, err := s.decisions()
	if err != nil {
		return err
	}
	statement, err := tmoVote.Preimage(cfg)
	if err != nil {
		return fmt.Errorf("timeout statement: %w", err)
	}
	epoch, round := tmoVote.Timeout.Epoch, tmoVote.GetRound()
	existing, stored, err := decisions.SignedDecision(storage.DecisionTimeout, epoch, round)
	if err != nil {
		return fmt.Errorf("reading signing decision: %w", err)
	}
	if existing != nil {
		if !bytes.Equal(existing, statement) {
			return fmt.Errorf("not safe to time-out, %w: epoch %d round %d", storage.ErrDecisionConflict, epoch, round)
		}
		recorded, err := s.decodeStoredTimeout(stored, epoch, round)
		if err != nil {
			return err
		}
		if err := s.storage.SetHighestVotedRound(round); err != nil {
			return fmt.Errorf("storing voted round: %w", err)
		}
		*tmoVote = *recorded
		return nil
	}
	safeToTimeout := func() error {
		if err := s.isSafeToTimeout(round, tmoVote.Timeout.GetHqcRound(), lastRoundTC); err != nil {
			return fmt.Errorf("%w, %w", ErrNotSafeToTimeout, err)
		}
		return nil
	}
	if d, admit, ok := s.journalDecider(); ok {
		// a signer in custody: the caller's message is not signed; the recorded timeout replaces it whole, as a retry's does
		recorded, err := d.decideTimeout(safeToTimeout, admit, signerjournal.TimeoutInput{Config: cfg, Timeout: tmoVote})
		if err != nil {
			return journalRefusal(err, ErrNotSafeToTimeout)
		}
		winner, err := s.decodeStoredTimeout(recorded, epoch, round)
		if err != nil {
			return err
		}
		*tmoVote = *winner
		return nil
	}
	if err := safeToTimeout(); err != nil {
		return err
	}
	if err := tmoVote.SignDomainBound(s.signer, cfg); err != nil {
		return err
	}
	message, err := types.Cbor.Marshal(tmoVote)
	if err != nil {
		tmoVote.Signature = nil
		return fmt.Errorf("encoding signed timeout: %w", err)
	}
	recorded, err := s.recordDecision(decisions, storage.DecisionTimeout, epoch, round, statement, message, DecisionMarks{Voted: round})
	if err != nil {
		tmoVote.Signature = nil // nothing signed is returned that is not on disk
		return err
	}
	if !bytes.Equal(recorded, message) {
		// the same statement was recorded first with another message (a different HighQC certificate or last TC, which PT does not sign):
		// the recorded one replaces the caller's whole message, as a retry does
		winner, err := s.decodeStoredTimeout(recorded, epoch, round)
		if err != nil {
			tmoVote.Signature = nil
			return err
		}
		*tmoVote = *winner
	}
	return nil
}

// recordDecision makes a new signed decision and the marks it raises durable before the message may leave, by the first of three paths the
// store offers: a signer-custody store records the decision and every mark in one journal transaction (MarkedDecisionStorage); the root store
// records the decision, its rounds and the message as the last vote in one bolt transaction (RoundsDecisionStorage), then the lock of a store
// that keeps one; any other store gets the decision, then the voting rounds, then (a vote) the lock certificate. An error releases nothing.
// It returns the message recorded for the statement, which the caller releases in place of its own when the two differ.
func (s *SafetyModule) recordDecision(decisions DecisionStorage, kind storage.DecisionKind, epoch, round uint64, statement, message []byte, marks DecisionMarks) (recorded []byte, err error) {
	if m, ok := decisions.(MarkedDecisionStorage); ok {
		// this store marks its own uncertain writes: the journal's refusals write nothing
		if recorded, err = m.RecordSignedDecisionMarked(kind, epoch, round, statement, message, marks); err != nil {
			return nil, fmt.Errorf("persisting signing decision: %w", err)
		}
		return recordedOrFault(recorded)
	}
	if r, ok := decisions.(RoundsDecisionStorage); ok {
		// the root store: the decision, its rounds and the message as the last vote in one transaction
		if recorded, err = r.RecordSignedDecisionWithRounds(kind, epoch, round, statement, message, marks.QCRound, marks.Voted); err != nil {
			return nil, uncertainWrite("persisting signing decision", err)
		}
		if l, ok := s.storage.(lockRecorder); ok && kind == storage.DecisionVote {
			if err := l.RecordLock(epoch, marks.Lock); err != nil {
				return nil, uncertainWrite("persisting the lock certificate", err)
			}
		}
		return recordedOrFault(recorded)
	}
	if recorded, err = decisions.RecordSignedDecision(kind, epoch, round, statement, message); err != nil {
		return nil, uncertainWrite("persisting signing decision", err)
	}
	if kind != storage.DecisionVote {
		if err := s.storage.SetHighestVotedRound(marks.Voted); err != nil {
			return nil, uncertainWrite("storing voted round", err)
		}
		return recordedOrFault(recorded)
	}
	if err := s.storage.SetHighestQcRound(marks.QCRound, marks.Voted); err != nil {
		return nil, uncertainWrite("persisting voting rounds", err)
	}
	if l, ok := s.storage.(lockRecorder); ok {
		// the certificate the vote locks on, kept with the key's signing history
		if err := l.RecordLock(epoch, marks.Lock); err != nil {
			return nil, uncertainWrite("persisting the lock certificate", err)
		}
	}
	return recordedOrFault(recorded)
}

// journalDecider is the custody store of a signer in custody: the store that makes a scheme 2 vote or timeout through the journal's
// one-transaction decision, with the admission of the signer's journal. Both name the same journal, or the module keeps the ordinary path.
type journalDecider interface {
	decisionJournal() *signerjournal.Journal
	decideVote(check func() error, admit signerjournal.Admit, in signerjournal.VoteInput) ([]byte, error)
	decideTimeout(check func() error, admit signerjournal.Admit, in signerjournal.TimeoutInput) ([]byte, error)
}

type journalSigner interface {
	journalAdmit() (*signerjournal.Journal, signerjournal.Admit)
}

func (s *SafetyModule) journalDecider() (journalDecider, signerjournal.Admit, bool) {
	js, ok := s.ordinarySigner().(journalSigner)
	if !ok {
		return nil, nil, false
	}
	d, ok := s.storage.(journalDecider)
	if !ok {
		return nil, nil, false
	}
	journal, admit := js.journalAdmit()
	if journal == nil || journal != d.decisionJournal() {
		return nil, nil, false
	}
	return d, admit, true
}

// journalRefusal classifies the journal's in-transaction re-checks as the rule refusals they are: a round at or below the epoch's voted round,
// or a timeout below the lock that a vote raised after the check.
func journalRefusal(err error, rule error) error {
	switch {
	case errors.Is(err, signerjournal.ErrBelowLock):
		return fmt.Errorf("%w, %w: %w", rule, ErrHighQcRoundTooLow, err)
	case errors.Is(err, signerjournal.ErrBelowMark):
		return fmt.Errorf("%w, %w: %w", rule, ErrAlreadyVotedForRound, err)
	}
	return err
}

// uncertainWrite is the failure of a write of the signing state. A store's refusal of a decision writes nothing.
func uncertainWrite(what string, err error) error {
	err = fmt.Errorf("%s: %w", what, err)
	if errors.Is(err, storage.ErrDecisionConflict) || errors.Is(err, storage.ErrBelowMark) || errors.Is(err, storage.ErrDecisionEpoch) {
		return err
	}
	return storage.PersistenceUncertain(err)
}

// recordedOrFault refuses a record call that succeeded without naming the message it recorded: nothing is released that the store did not
// name as on disk.
func recordedOrFault(recorded []byte) ([]byte, error) {
	if len(recorded) == 0 {
		return nil, fmt.Errorf("%w: the store recorded the decision without naming its message", ErrStoredMessage)
	}
	return recorded, nil
}

// recordedVote is the vote to release after its decision was recorded: the vote just signed when its message is the one recorded, else the
// recorded message, which the same statement was recorded with first (a different HighQC, which the statement does not sign). The recorded
// vote is checked as a retry checks it.
func (s *SafetyModule) recordedVote(signed *abdrc.VoteMsg, message, recorded []byte, block *drctypes.BlockData) (*abdrc.VoteMsg, error) {
	if bytes.Equal(recorded, message) {
		return signed, nil
	}
	var voteMsg abdrc.VoteMsg
	if err := types.Cbor.Unmarshal(recorded, &voteMsg); err != nil {
		return nil, fmt.Errorf("%w: vote epoch %d round %d: %w", ErrStoredMessage, block.Epoch, block.Round, err)
	}
	if voteMsg.VoteInfo == nil || voteMsg.VoteInfo.Epoch != block.Epoch || voteMsg.VoteInfo.RoundNumber != block.Round || voteMsg.Author != s.peerID {
		return nil, fmt.Errorf("%w: vote epoch %d round %d", ErrStoredMessage, block.Epoch, block.Round)
	}
	return &voteMsg, nil
}

// RecordedTimeout is the complete signed timeout this node recorded for (epoch, round), or nil when it recorded none. A node
// that restarted after signing a timeout sends this message again instead of building a new one from its (possibly advanced)
// HighQC, which the recorded decision would refuse. It is nil, without touching the store, for an epoch that signs legacy.
func (s *SafetyModule) RecordedTimeout(epoch, round uint64) (*abdrc.TimeoutMsg, error) {
	if err := s.fenced(epoch); err != nil {
		return nil, err
	}
	cfg, err := s.config(epoch)
	if err != nil {
		return nil, fmt.Errorf("signing configuration of epoch %d: %w", epoch, err)
	}
	if cfg.Scheme != votesig.SchemeDomainBound {
		return nil, nil // only scheme 2 records decisions; a legacy epoch never touches the decision store
	}
	decisions, err := s.decisions()
	if err != nil {
		if errors.Is(err, ErrNoDecisionStore) {
			return nil, nil // a store without decisions has recorded none
		}
		return nil, err
	}
	statement, stored, err := decisions.SignedDecision(storage.DecisionTimeout, epoch, round)
	if err != nil {
		return nil, fmt.Errorf("reading signing decision: %w", err)
	}
	if statement == nil {
		return nil, nil
	}
	recorded, err := s.decodeStoredTimeout(stored, epoch, round)
	if err != nil {
		return nil, err
	}
	if err := s.storage.SetHighestVotedRound(round); err != nil {
		return nil, uncertainWrite("storing voted round", err)
	}
	return recorded, nil
}

func (s *SafetyModule) decodeStoredTimeout(stored []byte, epoch, round uint64) (*abdrc.TimeoutMsg, error) {
	var msg abdrc.TimeoutMsg
	if err := types.Cbor.Unmarshal(stored, &msg); err != nil {
		return nil, fmt.Errorf("%w: timeout epoch %d round %d: %w", ErrStoredMessage, epoch, round, err)
	}
	if msg.Timeout == nil || msg.Timeout.Epoch != epoch || msg.Timeout.Round != round || msg.Author != s.peerID {
		return nil, fmt.Errorf("%w: timeout epoch %d round %d", ErrStoredMessage, epoch, round)
	}
	return &msg, nil
}
