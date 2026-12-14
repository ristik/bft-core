package consensus

import (
	"bytes"
	gocrypto "crypto"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/unicitynetwork/bft-core/core/logger"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/trustbase"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/votesig"
	"github.com/unicitynetwork/bft-core/core/rootchain/signerjournal"
	utbstore "github.com/unicitynetwork/bft-core/core/trustbase/store"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
	"github.com/unicitynetwork/bft-go-base/types"
)

// A root started from a checkpoint follows and signs nothing until every prerequisite of the design's section 2 holds for the epoch it would
// sign in. This file is the gate in front of the key. The key itself is in the signer journal's custody (package signerjournal) and signs only
// inside the journal's typed operations; the consensus module reaches it through custodySigner, which nothing outside this package can obtain,
// and the handoff services through the typed operations of checkpoint_custody_vr.go.

// ErrCheckpointVotingClosed is returned by every signing path of a checkpoint-started root whose voting prerequisites do not hold. The error
// names the first missing prerequisite.
var ErrCheckpointVotingClosed = errors.New("checkpoint voting is closed")

// Voting prerequisites, in the order the gate checks them.
const (
	PrereqCustody    = "custody"    // the signer journal is open, active and exclusively held
	PrereqGeneration = "generation" // this build permits checkpoint-started signing in the journal's generation
	PrereqGate       = "gate"       // the journal's persistent voting gate is on for its generation
	PrereqHistory    = "history"    // the epoch is not older than the newest epoch the key signed in
	PrereqMembership = "membership" // the installed roster of the epoch names this identity with this key and a weight
	PrereqAdmission  = "admission"  // a first-use key signs only in an epoch after the one it was admitted at
	PrereqSuffix     = "suffix"     // the root has installed and executed into the epoch it signs in
	PrereqLock       = "lock"       // the verified chain holds the key's lock certificate, or one above it
	PrereqDuties     = "duties"     // every observer duty is reconstructed at the committed head
)

type votingClosed struct {
	prerequisite string
	detail       string
}

func (e *votingClosed) Error() string {
	return fmt.Sprintf("%s: %s: %s", ErrCheckpointVotingClosed, e.prerequisite, e.detail)
}

func (e *votingClosed) Is(target error) bool { return target == ErrCheckpointVotingClosed }

func closed(prerequisite, format string, args ...any) error {
	return &votingClosed{prerequisite: prerequisite, detail: fmt.Sprintf(format, args...)}
}

// DutyCompleteness reports whether every observer duty of this root is reconstructed at its committed head (epoch, round): nil when it is,
// otherwise the duty that is not. The manager's own is PR 2's duty report (CheckpointDuties) at exactly that position.
type DutyCompleteness interface {
	DutiesComplete(epoch, round uint64) error
}

// CheckpointCustody is the signer custody of a checkpoint-started root: its open journal, which holds the consensus key.
type CheckpointCustody struct {
	Journal *signerjournal.Journal
	// Duties is the duty completeness of the committed head; nil is the manager's own reconstruction (managerDuties), derived in the
	// background per committed head. A test may put another in its place; no production path does.
	Duties DutyCompleteness
}

// WithCheckpointCustody lets a checkpoint-started root sign through the voting gate. Without it such a root follows and signs nothing.
func WithCheckpointCustody(c CheckpointCustody) Option {
	return func(o *Optional) { o.Custody = &c }
}

// checkpointVotingGenerations names, as comma-separated hex UTB genesis entry IDs, the generations this build may sign in from a checkpoint
// start. It is empty in every production package; a qualification build sets it with
// -ldflags "-X github.com/unicitynetwork/bft-core/core/rootchain/consensus.checkpointVotingGenerations=<id>[,<id>]".
var checkpointVotingGenerations = "" // CI (go-ci "default build allowlist") fails the build if this default is not empty

// CheckpointVotingGenerations lists the generations this build may sign from a checkpoint start in, as canonical
// 0x-prefixed hex, in allowlist order. It is the build's report of its own allowlist: a package build and the generation
// ceremony compare it with the generation they are building for. Production builds report none.
func CheckpointVotingGenerations() []string {
	list := []string{}
	for _, id := range parseCheckpointVotingGenerations(checkpointVotingGenerations) {
		list = append(list, "0x"+hex.EncodeToString(id[:]))
	}
	return list
}

// parseCheckpointVotingGenerations is the one parser of the allowlist: the report and the gate both read it, so they cannot drift.
// Malformed entries (not 32 bytes of hex, with an optional 0x) are skipped and permit nothing.
func parseCheckpointVotingGenerations(value string) [][32]byte {
	var ids [][32]byte
	for _, id := range strings.Split(value, ",") {
		raw, err := hex.DecodeString(strings.TrimPrefix(strings.TrimSpace(id), "0x"))
		if err == nil && len(raw) == 32 {
			ids = append(ids, [32]byte(raw))
		}
	}
	return ids
}

// CheckpointVotingPermitted reports whether this build may sign from a checkpoint start in the generation.
func CheckpointVotingPermitted(generation [32]byte) bool {
	for _, id := range parseCheckpointVotingGenerations(checkpointVotingGenerations) {
		if id == generation {
			return true
		}
	}
	return false
}

// votingGate decides, for one checkpoint-started root, whether it may sign now.
type votingGate struct {
	journal   *signerjournal.Journal
	binding   signerjournal.Binding
	trust     *trustbase.TrustBaseStore
	installed func() uint64
	committed func() (epoch, round uint64)
	highQC    func() *drctypes.QuorumCert
	// anchor is the epoch anchor this root installed (its durable safety record): the parent of an epoch's first block, which a vote on that
	// block locks on
	anchor func() (*drctypes.EpochAnchor, error)
	duties DutyCompleteness
	// refuse is the manager's signing fence (#1611): a durable signing conflict or a temporary hold refuses every statement the gate admits
	refuse func(epoch uint64) error
}

// custody is the part of the gate that does not depend on the chain: the journal is usable, the build permits the generation and the gate is
// on for it.
func (g *votingGate) custody() (signerjournal.Header, error) {
	h, err := g.journal.Header()
	if err != nil {
		return h, closed(PrereqCustody, "%v", err)
	}
	if err := g.journal.Usable(); err != nil {
		return h, closed(PrereqCustody, "%v", err)
	}
	if !h.Binding.Equal(g.binding) {
		return h, closed(PrereqCustody, "%v", signerjournal.ErrBinding)
	}
	if !CheckpointVotingPermitted(h.Binding.Generation) {
		return h, closed(PrereqGeneration, "this build does not permit checkpoint-started signing in generation %x", h.Binding.Generation[:8])
	}
	if !h.GateOpen() {
		return h, closed(PrereqGate, "the persistent checkpoint-voting gate is off")
	}
	return h, nil
}

// suffixAndDuties checks that the root executes the epoch it signs in and that its duties are reconstructed at the exact committed head.
func (g *votingGate) suffixAndDuties(epoch uint64) error {
	if installed := g.installed(); installed != epoch {
		return closed(PrereqSuffix, "installed epoch %d, signing epoch %d", installed, epoch)
	}
	committedEpoch, round := g.committed()
	if committedEpoch != epoch {
		return closed(PrereqSuffix, "the committed head is in epoch %d, signing epoch %d", committedEpoch, epoch)
	}
	if g.duties == nil {
		return closed(PrereqDuties, "no duty reconstruction is available")
	}
	// the answer is of exactly this committed position; the manager's own derives it off the signing path and never blocks for long
	if err := g.duties.DutiesComplete(committedEpoch, round); err != nil {
		return closed(PrereqDuties, "%v", err)
	}
	return nil
}

// anchorHolds reports whether the epoch anchor this root installed is the block at round of the epoch.
func (g *votingGate) anchorHolds(epoch, round uint64) bool {
	if g.anchor == nil {
		return false
	}
	a, err := g.anchor()
	return err == nil && a != nil && a.Epoch == epoch && a.Slot == round
}

// lock checks that the verified chain holds the key's lock in the epoch: the certificate the key last voted on top of, or one above it. A
// root whose restored chain is below the lock would refuse every proposal it may vote for; a different certificate at the lock's round means
// two certificates of one round, which this root does not resolve by voting.
func (g *votingGate) lock(epoch uint64) error {
	m, err := g.journal.Marks(epoch)
	if err != nil {
		return closed(PrereqCustody, "%v", err)
	}
	if m.QCRound == 0 {
		return nil
	}
	local := g.highQC()
	if local == nil || local.VoteInfo == nil || local.VoteInfo.Epoch != epoch || local.GetRound() < m.QCRound {
		// A vote on an epoch's first block locks on the epoch's anchor: the block extends the anchor, which carries no certificate, so until
		// the epoch's first certificate forms the chain holds the lock by the anchor it installed. Closing on it would silence the key until a
		// certificate forms, and the certificate may need this key's timeout (the collector of the first round's votes crashed).
		if len(m.QC) == 0 && g.anchorHolds(epoch, m.QCRound) {
			return nil
		}
		return closed(PrereqLock, "the verified chain is below the key's lock at round %d of epoch %d", m.QCRound, epoch)
	}
	if local.GetRound() == m.QCRound && len(m.QC) != 0 {
		var lock drctypes.QuorumCert
		if err := types.Cbor.Unmarshal(m.QC, &lock); err != nil {
			return closed(PrereqCustody, "the journal's lock certificate: %v", err)
		}
		a, aerr := types.Cbor.Marshal(lock.VoteInfo)
		b, berr := types.Cbor.Marshal(local.VoteInfo)
		if aerr != nil || berr != nil || !bytes.Equal(a, b) {
			return closed(PrereqLock, "the verified chain certifies another block at the key's lock round %d", m.QCRound)
		}
	}
	return nil
}

// admitSigning is the permission to sign now: the root's signing fence (a recorded conflict, a temporary hold of the start, a pending resume check,
// #1611) and then every prerequisite of admitVote. Eligibility questions -- is this root a voter of the epoch, is it silent -- ask admitVote alone: a
// root whose signatures are held is still the voter it is.
func (g *votingGate) admitSigning(epoch uint64) error {
	if g.refuse != nil {
		if err := g.refuse(epoch); err != nil {
			return err
		}
	}
	return g.admitVote(epoch)
}

// admitVote is every prerequisite of a consensus signature in the epoch: a proposal, vote, timeout or endorsement.
func (g *votingGate) admitVote(epoch uint64) error {
	h, err := g.custody()
	if err != nil {
		return err
	}
	if epoch < h.MaxEpoch || epoch < h.AdmittedEpoch {
		return closed(PrereqHistory, "epoch %d is below the key's signing history (epoch %d)", epoch, max(h.MaxEpoch, h.AdmittedEpoch))
	}
	if err := g.member(epoch); err != nil {
		return err
	}
	if h.Mode == signerjournal.ModeFirstUse && epoch <= h.AdmittedEpoch {
		return closed(PrereqAdmission, "a first-use key admitted at epoch %d signs from a later epoch", h.AdmittedEpoch)
	}
	if err := g.suffixAndDuties(epoch); err != nil {
		return err
	}
	return g.lock(epoch)
}

// admitReadiness is the prerequisite of the candidate-bound readiness receipt: custody, the generation's permission and the gate, and a root
// that executes its installed epoch with its duties reconstructed. Membership is not required: the receipt is the joiner's, in its own
// signing domain, and grants no vote.
func (g *votingGate) admitReadiness() (uint64, error) {
	h, err := g.custody()
	if err != nil {
		return 0, err
	}
	epoch := g.installed()
	if g.refuse != nil {
		if err := g.refuse(epoch); err != nil {
			return 0, err
		}
	}
	if epoch < h.MaxEpoch {
		return 0, closed(PrereqHistory, "epoch %d is below the key's signing history (epoch %d)", epoch, h.MaxEpoch)
	}
	return epoch, g.suffixAndDuties(epoch)
}

// member checks the installed roster of the epoch: this identity, with exactly the journal's key and a weight.
func (g *votingGate) member(epoch uint64) error {
	tb, err := g.trust.GetByEpoch(epoch)
	if err != nil {
		return closed(PrereqMembership, "epoch %d: %v", epoch, err)
	}
	for _, n := range tb.RootNodes {
		if n.NodeID != g.binding.NodeID {
			continue
		}
		if !bytes.Equal(n.SigKey, g.binding.Key) {
			return closed(PrereqMembership, "epoch %d names this identity with another key", epoch)
		}
		if n.Stake == 0 {
			return closed(PrereqMembership, "epoch %d gives this identity no weight", epoch)
		}
		return nil
	}
	return closed(PrereqMembership, "epoch %d does not name this identity", epoch)
}

// VotingStatus is the local operator report of a checkpoint-started root's signing: its custody and the first prerequisite that is missing.
type VotingStatus struct {
	Mode       string `json:"mode,omitempty"`
	State      string `json:"state"`
	Session    uint64 `json:"session,omitempty"`
	Gate       bool   `json:"gate"`
	Generation string `json:"generation,omitempty"`
	Voting     bool   `json:"voting"`
	Readiness  bool   `json:"readiness"`
	Missing    string `json:"missing,omitempty"`
	Detail     string `json:"detail,omitempty"`
	// ReadinessMissing is the first missing prerequisite of the readiness receipt, which needs no membership.
	ReadinessMissing string `json:"readinessMissing,omitempty"`
}

func (g *votingGate) status() VotingStatus {
	h, herr := g.journal.Header()
	s := VotingStatus{State: "unreadable"}
	if herr == nil {
		s = VotingStatus{Mode: h.Mode.String(), State: h.State.String(), Session: h.Session, Gate: h.GateOpen(),
			Generation: hex.EncodeToString(h.Binding.Generation[:])}
	}
	vote := g.admitSigning(g.installed()) // what it may sign now: a held root reports its hold
	_, readiness := g.admitReadiness()
	s.Voting, s.Readiness = vote == nil, readiness == nil
	var c *votingClosed
	if errors.As(vote, &c) {
		s.Missing, s.Detail = c.prerequisite, c.detail
	} else if vote != nil {
		s.Missing, s.Detail = "error", vote.Error()
	}
	if errors.As(readiness, &c) {
		s.ReadinessMissing = c.prerequisite
	} else if readiness != nil {
		s.ReadinessMissing = "error"
	}
	return s
}

// custodySigner is the consensus module's signer of a checkpoint-started root: the consensus bytes this package constructs (votes, timeouts,
// proposals, consensus endorsements) are signed by the journal under the full voting admission and recorded before the signature returns.
// It is never handed out of this package.
type custodySigner struct {
	journal *signerjournal.Journal
	admit   signerjournal.Admit
}

// journalAdmit names the journal the signer signs through and its admission, for the journal's one-transaction decisions.
func (s *custodySigner) journalAdmit() (*signerjournal.Journal, signerjournal.Admit) {
	return s.journal, s.admit
}

func (s *custodySigner) SignBytes(data []byte) ([]byte, error) {
	return s.journal.SignConsensus(s.admit, data, false)
}

func (s *custodySigner) SignHash(hash []byte) ([]byte, error) {
	return s.journal.SignConsensus(s.admit, hash, true)
}

// MarshalPrivateKey refuses: a key in custody never leaves the fence.
func (s *custodySigner) MarshalPrivateKey() ([]byte, error) {
	return nil, errors.New("a key in signer custody cannot be exported")
}

func (s *custodySigner) Verifier() (abcrypto.Verifier, error) { return s.journal.Verifier() }

// custodyRoot is what the custody safety store needs of the root store.
type custodyRoot interface {
	SafetyStorage
	DecisionStorage
	ProposalStorage
	ReadEpochAnchorSafety() (*drctypes.EpochAnchor, error)
	PeekSigningState() (storage.SigningState, error)
}

// custodySafetyStore is the safety storage of a checkpoint-started root. The journal is authoritative and outside the replaceable root store:
// every read takes the higher of the two, every write reaches the journal first, and a decision the journal refuses is never released. The
// root store's records stay as they are for the paths that read them.
type custodySafetyStore struct {
	root    custodyRoot
	journal *signerjournal.Journal
	// mu serializes every mark and decision writer of the store, and a decision's check with its commit (decideVote, decideTimeout): no mark
	// of either store moves between the safety module's check and the commit of a decision made through the store.
	mu sync.Mutex
}

// epoch is the epoch of the root store's safety record, which the epoch-less SafetyStorage methods refer to.
func (s *custodySafetyStore) epoch() (uint64, error) {
	a, err := s.root.ReadEpochAnchorSafety()
	if err != nil {
		return 0, err
	}
	if a == nil {
		return 0, errors.New("a checkpoint-started root store has no installed epoch anchor")
	}
	return a.Epoch, nil
}

// failClosed is the mark a read reports when it cannot read the journal: no round is above it.
const failClosed = ^uint64(0)

func (s *custodySafetyStore) GetHighestVotedRound() uint64 {
	epoch, err := s.epoch()
	if err != nil {
		return failClosed
	}
	m, err := s.journal.Marks(epoch)
	if err != nil {
		return failClosed
	}
	return max(s.root.GetHighestVotedRound(), m.Voted)
}

func (s *custodySafetyStore) SetHighestVotedRound(round uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.setHighestVotedRound(round)
}

func (s *custodySafetyStore) setHighestVotedRound(round uint64) error {
	epoch, err := s.epoch()
	if err != nil {
		return err
	}
	if err := s.journal.Raise(epoch, round, 0, nil); err != nil {
		return err
	}
	return s.root.SetHighestVotedRound(round)
}

func (s *custodySafetyStore) GetHighestQcRound() uint64 {
	epoch, err := s.epoch()
	if err != nil {
		return failClosed
	}
	m, err := s.journal.Marks(epoch)
	if err != nil {
		return failClosed
	}
	return max(s.root.GetHighestQcRound(), m.QCRound)
}

// PeekSigningState reports the signing state of both stores with their errors: the journal's marks are authoritative and outside the replaceable
// root store, and the retained messages are the root store's. Nothing is substituted for a read that failed, so a start that cannot read the marks
// stays fenced instead of comparing a certificate with a default.
func (s *custodySafetyStore) PeekSigningState() (storage.SigningState, error) {
	epoch, err := s.epoch()
	if err != nil {
		return storage.SigningState{}, err
	}
	m, err := s.journal.Marks(epoch)
	if err != nil {
		return storage.SigningState{}, fmt.Errorf("reading the signer journal's marks of epoch %d: %w", epoch, err)
	}
	root, err := s.root.PeekSigningState()
	if err != nil {
		return storage.SigningState{}, err
	}
	// the root store's marks are bound to the epoch of its own safety record: they are merged only into the same epoch's journal marks, never
	// relabelled -- a genesis mark is not a mark of the anchored epoch. Two stores of different epochs are a state that cannot be compared yet
	// (an installation between the two), not a contradiction: the read is refused, and the caller stays fenced and reads again.
	if root.Epoch != epoch {
		return storage.SigningState{}, fmt.Errorf("the root store's signing state is of epoch %d but the journal's of epoch %d", root.Epoch, epoch)
	}
	root.HighestVotedRound = max(root.HighestVotedRound, m.Voted)
	return root, nil
}

func (s *custodySafetyStore) SetHighestQcRound(qcRound, votedRound uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.setHighestQcRound(qcRound, votedRound)
}

func (s *custodySafetyStore) setHighestQcRound(qcRound, votedRound uint64) error {
	epoch, err := s.epoch()
	if err != nil {
		return err
	}
	if err := s.journal.Raise(epoch, votedRound, qcRound, nil); err != nil {
		return err
	}
	return s.root.SetHighestQcRound(qcRound, votedRound)
}

// RecordLock keeps the certificate of the key's lock with its round, so a transfer carries it and admission can reconcile it with the chain.
func (s *custodySafetyStore) RecordLock(epoch uint64, qc *drctypes.QuorumCert) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.recordLock(epoch, qc)
}

func (s *custodySafetyStore) recordLock(epoch uint64, qc *drctypes.QuorumCert) error {
	if qc == nil || qc.VoteInfo == nil {
		return nil
	}
	raw, err := types.Cbor.Marshal(qc)
	if err != nil {
		return err
	}
	return s.journal.Raise(epoch, 0, qc.GetRound(), raw)
}

func (s *custodySafetyStore) SignedDecision(kind storage.DecisionKind, epoch, round uint64) (statement, message []byte, err error) {
	statement, message, err = s.journal.SignedDecision(signerjournal.DecisionKind(kind), epoch, round)
	if err != nil || statement != nil {
		return statement, message, err
	}
	return s.root.SignedDecision(kind, epoch, round)
}

// RecordSignedDecision records the decision in the journal first and then in the root store. The message it returns, and the one the root
// store is given, is the journal's: the message first recorded for the statement, which is the only one that may leave the node.
func (s *custodySafetyStore) RecordSignedDecision(kind storage.DecisionKind, epoch, round uint64, statement, message []byte) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.recordSignedDecision(kind, epoch, round, statement, message)
}

func (s *custodySafetyStore) recordSignedDecision(kind storage.DecisionKind, epoch, round uint64, statement, message []byte) ([]byte, error) {
	recorded, err := s.journal.RecordSignedDecision(signerjournal.DecisionKind(kind), epoch, round, statement, message)
	if err != nil {
		if errors.Is(err, signerjournal.ErrDecisionConflict) {
			return nil, fmt.Errorf("%w: %w", storage.ErrDecisionConflict, err)
		}
		return nil, err
	}
	if _, err := s.root.RecordSignedDecision(kind, epoch, round, statement, recorded); err != nil {
		return nil, err
	}
	return recorded, nil
}

// RecordSignedDecisionMarked records the decision and raises its marks — the voted round, a vote's QC round and its lock certificate — in one
// journal transaction (one fsync) before anything is written to the root store, so the journal holds the decision and its marks together or
// neither. A crash after that transaction leaves the root store behind the journal, which every read already covers by taking the higher of
// the two. The marks are those of the root store's epoch, as the epoch-less SafetyStorage writes them: a decision of another epoch is written
// in turn instead. The root store's half is one write too when the root store offers it (RoundsDecisionStorage): the decision, its rounds and
// the message as the last vote. The message returned, and the one the root store is given, is the journal's recorded message.
func (s *custodySafetyStore) RecordSignedDecisionMarked(kind storage.DecisionKind, epoch, round uint64, statement, message []byte, marks DecisionMarks) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	current, err := s.epoch()
	if err != nil {
		return nil, err
	}
	if current != epoch {
		return s.recordInTurn(kind, epoch, round, statement, message, marks)
	}
	raises := []signerjournal.MarkRaise{{Voted: marks.Voted, QCRound: marks.QCRound}}
	if kind == storage.DecisionVote && marks.Lock != nil && marks.Lock.VoteInfo != nil {
		raw, err := types.Cbor.Marshal(marks.Lock)
		if err != nil {
			return nil, err
		}
		raises = append(raises, signerjournal.MarkRaise{QCRound: marks.Lock.GetRound(), QC: raw})
	}
	recorded, err := s.journal.RecordSignedDecisionRaising(signerjournal.DecisionKind(kind), epoch, round, statement, message, raises...)
	if err != nil {
		if errors.Is(err, signerjournal.ErrDecisionConflict) {
			return nil, fmt.Errorf("%w: %w", storage.ErrDecisionConflict, err)
		}
		return nil, err
	}
	if r, ok := s.root.(RoundsDecisionStorage); ok {
		if _, err := r.RecordSignedDecisionWithRounds(kind, epoch, round, statement, recorded, marks.QCRound, marks.Voted); err != nil {
			return nil, err
		}
		return recorded, nil
	}
	if _, err := s.root.RecordSignedDecision(kind, epoch, round, statement, recorded); err != nil {
		return nil, err
	}
	if kind == storage.DecisionVote {
		err = s.root.SetHighestQcRound(marks.QCRound, marks.Voted)
	} else {
		err = s.root.SetHighestVotedRound(marks.Voted)
	}
	if err != nil {
		return nil, err
	}
	return recorded, nil
}

// recordInTurn writes a decision and its marks one after the other, the decision first, as the safety module does for a store that cannot
// write them together.
func (s *custodySafetyStore) recordInTurn(kind storage.DecisionKind, epoch, round uint64, statement, message []byte, marks DecisionMarks) ([]byte, error) {
	recorded, err := s.recordSignedDecision(kind, epoch, round, statement, message)
	if err != nil {
		return nil, err
	}
	if kind != storage.DecisionVote {
		err = s.setHighestVotedRound(marks.Voted)
	} else if err = s.setHighestQcRound(marks.QCRound, marks.Voted); err == nil {
		err = s.recordLock(epoch, marks.Lock)
	}
	if err != nil {
		return nil, err
	}
	return recorded, nil
}

func (s *custodySafetyStore) decisionJournal() *signerjournal.Journal { return s.journal }

// errSlotBelowRootEpoch refuses, before anything is signed, a decision of an epoch older than the root store's safety epoch.
var errSlotBelowRootEpoch = errors.New("the decision's epoch is older than the root store's safety epoch")

// decideVote makes one vote through the journal's one-transaction decision (signerjournal.DecideVote): under the store's mutex, check runs
// the safety module's vote rule, the journal signs and records the vote with its marks in one transaction, and then the root store's half is
// written: the decision, its rounds and the message as the last vote in one transaction when the root store is in the vote's epoch, the
// decision alone otherwise (its epoch-less marks are the root store's epoch's; every read takes the higher of the two stores). It returns the
// recorded vote: the one signed, or the vote recorded first with the same statement.
func (s *custodySafetyStore) decideVote(check func() error, admit signerjournal.Admit, in signerjournal.VoteInput) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	epoch, round := in.Vote.VoteInfo.Epoch, in.Vote.VoteInfo.RoundNumber
	qcRound := in.Vote.VoteInfo.ParentRoundNumber
	return s.decide(storage.DecisionVote, epoch, round, qcRound, check, func() ([]byte, []byte, error) { return s.journal.DecideVote(admit, in) })
}

// decideTimeout is decideVote for a timeout (signerjournal.DecideTimeout), whose journal transaction also re-checks the timeout's high QC
// against the epoch's QC round.
func (s *custodySafetyStore) decideTimeout(check func() error, admit signerjournal.Admit, in signerjournal.TimeoutInput) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	epoch, round := in.Timeout.Timeout.Epoch, in.Timeout.Timeout.Round
	return s.decide(storage.DecisionTimeout, epoch, round, 0, check, func() ([]byte, []byte, error) { return s.journal.DecideTimeout(admit, in) })
}

func (s *custodySafetyStore) decide(kind storage.DecisionKind, epoch, round, qcRound uint64, check func() error, decide func() ([]byte, []byte, error)) ([]byte, error) {
	current, err := s.epoch()
	if err != nil {
		return nil, err
	}
	if epoch < current {
		return nil, fmt.Errorf("%w: %d, root store at %d", errSlotBelowRootEpoch, epoch, current)
	}
	if err := check(); err != nil {
		return nil, err
	}
	statement, recorded, err := decide()
	if err != nil {
		if errors.Is(err, signerjournal.ErrDecisionConflict) {
			return nil, fmt.Errorf("%w: %w", storage.ErrDecisionConflict, err)
		}
		return nil, err
	}
	if epoch != current {
		if _, err := s.root.RecordSignedDecision(kind, epoch, round, statement, recorded); err != nil {
			return nil, err
		}
		return recorded, nil
	}
	if r, ok := s.root.(RoundsDecisionStorage); ok {
		if _, err := r.RecordSignedDecisionWithRounds(kind, epoch, round, statement, recorded, qcRound, round); err != nil {
			return nil, err
		}
		return recorded, nil
	}
	if _, err := s.root.RecordSignedDecision(kind, epoch, round, statement, recorded); err != nil {
		return nil, err
	}
	if kind == storage.DecisionVote {
		err = s.root.SetHighestQcRound(qcRound, round)
	} else {
		err = s.root.SetHighestVotedRound(round)
	}
	if err != nil {
		return nil, err
	}
	return recorded, nil
}

func (s *custodySafetyStore) ReadProposalRecord() (storage.ProposalRecord, error) {
	p, err := s.journal.ProposalReservation()
	if err != nil {
		return storage.ProposalRecord{}, err
	}
	root, err := s.root.ReadProposalRecord()
	if err != nil {
		return storage.ProposalRecord{}, err
	}
	if root.Covers(p.Epoch, p.Round) {
		return root, nil
	}
	return storage.ProposalRecord{Epoch: p.Epoch, Round: p.Round, Hash: p.Hash}, nil
}

func (s *custodySafetyStore) ReserveProposal(p storage.ProposalRecord) error {
	if err := s.journal.ReserveProposal(signerjournal.Proposal{Epoch: p.Epoch, Round: p.Round, Hash: p.Hash}); err != nil {
		if errors.Is(err, signerjournal.ErrProposalReserved) {
			return fmt.Errorf("%w: %w", storage.ErrProposalAlreadyReserved, err)
		}
		return err
	}
	return s.root.ReserveProposal(p)
}

// lockRecorder is a safety store that keeps the key's lock certificate.
type lockRecorder interface {
	RecordLock(epoch uint64, qc *drctypes.QuorumCert) error
}

// checkpointCustodyOf checks the custody against this root — the journal's binding is this deployment, this identity and the key it holds —
// and returns the gate, the custody signer and the custody safety store the manager signs through.
func checkpointCustodyOf(c CheckpointCustody, nodeID string, network types.NetworkID, store any, trust *trustbase.TrustBaseStore,
	utb *utbstore.Store, installed func() uint64, committed func() (uint64, uint64), highQC func() *drctypes.QuorumCert,
) (*votingGate, abcrypto.Signer, SafetyStorage, error) {
	if c.Journal == nil {
		return nil, nil, nil, errors.New("signer custody needs its journal")
	}
	if utb == nil {
		return nil, nil, nil, errors.New("signer custody needs the UTB store that names the generation")
	}
	generation, err := GenerationOf(utb)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("the generation's UTB genesis entry: %w", err)
	}
	binding := signerjournal.Binding{Network: network, Generation: generation, NodeID: nodeID, Key: c.Journal.PublicKey()}
	h, err := c.Journal.Header()
	if err != nil {
		return nil, nil, nil, err
	}
	if !h.Binding.Equal(binding) {
		return nil, nil, nil, fmt.Errorf("%w: the journal is not this root's", signerjournal.ErrBinding)
	}
	root, ok := store.(custodyRoot)
	if !ok {
		return nil, nil, nil, errors.New("signer custody needs the root store's safety records")
	}
	gate := &votingGate{journal: c.Journal, binding: binding, trust: trust, installed: installed, committed: committed, highQC: highQC,
		anchor: root.ReadEpochAnchorSafety, duties: c.Duties}
	signer := &custodySigner{journal: c.Journal, admit: func() (uint64, error) {
		epoch := installed()
		return epoch, gate.admitSigning(epoch)
	}}
	return gate, signer, &custodySafetyStore{root: root, journal: c.Journal}, nil
}

// CheckpointVoting reports a checkpoint-started root's signing: nil for a root without signer custody.
func (x *ConsensusManager) CheckpointVoting() *VotingStatus {
	if x.voting == nil {
		return nil
	}
	s := x.voting.status()
	return &s
}

// cachedCheckpointDuties reads the last completed result for the status report without starting or waiting for locked derivations.
type cachedCheckpointDuties struct {
	store   *storage.BlockStore
	deriver *dutyDeriver
}

func (d cachedCheckpointDuties) DutiesComplete(epoch, round uint64) error {
	last := d.deriver.last.Load()
	if last == nil || last.at != (dutyPos{store: d.store, epoch: epoch, round: round}) {
		return fmt.Errorf("the duties at epoch %d round %d are still being derived", epoch, round)
	}
	return last.err
}

// checkpointVotingAt reports the gate's view of the same published head used by the status response.
func (x *ConsensusManager) checkpointVotingAt(store *storage.BlockStore, view storage.CheckpointView) *VotingStatus {
	if x.voting == nil {
		return nil
	}
	gate := *x.voting
	gate.committed = view.CommittedPosition
	gate.highQC = view.HighQC
	if d, ok := gate.duties.(*dutyDeriver); ok {
		gate.duties = cachedCheckpointDuties{store: store, deriver: d}
	}
	status := gate.status()
	return &status
}

// checkpointSilent reports whether this root takes no part in the consensus rounds: a checkpoint-started root does not propose, vote or time
// out while it has no signer custody or its voting gate is closed for the installed epoch. It keeps following either way.
func (x *ConsensusManager) checkpointSilent() bool {
	if !x.IsCheckpointFollower() {
		return false
	}
	return x.voting == nil || x.voting.admitSigning(x.InstalledRootEpoch()) != nil
}

// TransferSigningState is a root store's fenced signing state in the form a transfer package carries it.
func TransferSigningState(st storage.SigningState) signerjournal.SigningState {
	out := signerjournal.SigningState{Epoch: st.Epoch, Marks: signerjournal.Marks{Voted: st.HighestVotedRound, QCRound: st.HighestQcRound, QC: st.HighQC},
		Proposal: signerjournal.Proposal{Epoch: st.Proposal.Epoch, Round: st.Proposal.Round, Hash: st.Proposal.Hash}}
	for _, d := range st.Decisions {
		out.Decisions = append(out.Decisions, signerjournal.Decision{Kind: signerjournal.DecisionKind(d.Kind), Epoch: d.Epoch, Round: d.Round,
			Statement: d.Statement, Message: d.Message})
	}
	return out
}

// GenerationOf is the generation a signer journal binds to: the entry ID of the UTB store's genesis entry.
func GenerationOf(utb *utbstore.Store) ([32]byte, error) {
	genesis, err := utb.Entry(utb.GenesisEpoch())
	if err != nil {
		return [32]byte{}, err
	}
	return genesis.EntryID()
}

// ErrKeyPreviouslyActive refuses first-use custody for a key that a verified roster already named: it may have signed, and only its
// authoritative signing store (the returning path) or a fresh binding through normal membership can make it a voter.
var ErrKeyPreviouslyActive = errors.New("the consensus key is named by a verified roster: it is not a first-use key")

// FirstUseEpoch checks the generation's pinned, verified UTB history from its genesis entry to its tip: no roster names the key under any
// identity. It returns the tip epoch, at and below which the key may not sign. Absence of a published vote proves nothing; presence in a
// roster is what makes a key previously active.
func FirstUseEpoch(utb *utbstore.Store, key []byte) (uint64, error) {
	if utb == nil {
		return 0, errors.New("first-use custody is checked against the generation's pinned UTB history")
	}
	tip := utb.Tip()
	if tip.Epoch == 0 {
		return 0, errors.New("the UTB history is empty")
	}
	for epoch := utb.GenesisEpoch(); epoch <= tip.Epoch; epoch++ {
		e, err := utb.Entry(epoch)
		if err != nil {
			return 0, fmt.Errorf("the verified UTB entry of epoch %d: %w", epoch, err)
		}
		for _, n := range e.RootNodes {
			if n != nil && bytes.Equal(n.SigKey, key) {
				return 0, fmt.Errorf("%w: epoch %d names it as %s", ErrKeyPreviouslyActive, epoch, n.NodeID)
			}
		}
	}
	return tip.Epoch, nil
}

// fault latches the journal's fault: another instance holds the key, or the journal was restored. This instance signs nothing more.
func (x *ConsensusManager) fault(cause string) {
	if err := x.voting.journal.Fault(cause); err != nil {
		x.log.Error("latching the signer journal's fault failed", logger.Error(err))
		return
	}
	x.log.Error("signer custody faulted: this root signs nothing more", "cause", cause)
}

// recordsDecisions reports whether the epoch's signing records every decision of the kind (a scheme 2 timeout; a vote of a scheme 2 or UTB
// epoch), so that a decision of the key without a record is evidence.
func (x *ConsensusManager) recordsDecisions(kind storage.DecisionKind, epoch uint64) (votesig.Config, bool) {
	cfg, err := x.trustBaseStore.SigningConfig(epoch)
	if err != nil {
		return cfg, false
	}
	return cfg, cfg.Scheme == votesig.SchemeDomainBound || (kind == storage.DecisionVote && cfg.UTB)
}

// ownKeyAt reports whether a statement of this root's node id in the epoch is a statement of the custody's key: the epoch's verified roster
// names the node id with exactly the journal's key. A node id re-enrolled with a fresh key (the recovery of a lost store) sees verified
// statements of its old key under the same id; those are not this key's and are never judged. A first-use journal judges nothing at or
// below the epoch it was admitted at: no instance of a newly generated key signed there.
func (x *ConsensusManager) ownKeyAt(epoch uint64) bool {
	tb, err := x.trustBaseStore.GetByEpoch(epoch)
	if err != nil || tb == nil {
		return false
	}
	h, err := x.voting.journal.Header()
	if err != nil || h.Mode == signerjournal.ModeFirstUse && epoch <= h.AdmittedEpoch {
		return false
	}
	key := x.voting.journal.PublicKey()
	for _, n := range tb.GetRootNodes() {
		if n != nil && n.NodeID == x.id.String() {
			return bytes.Equal(n.SigKey, key)
		}
	}
	return false
}

// judgeDecision compares a verified decision signed by this root's key with the journal: a statement that differs from the recorded one, or
// a decision above the epoch's mark that the journal never released, latches the fault. A decision at or below the mark without a record is
// not judged (the record may predate the history the journal holds).
func (x *ConsensusManager) judgeDecision(kind storage.DecisionKind, epoch, round uint64, statement []byte, prefix int) {
	recorded, _, err := x.voting.journal.SignedDecision(signerjournal.DecisionKind(kind), epoch, round)
	if err != nil {
		return
	}
	if recorded == nil {
		m, err := x.voting.journal.Marks(epoch)
		if err != nil || round <= m.Voted {
			return
		}
		x.fault(fmt.Sprintf("a decision of kind %d at epoch %d round %d signed by this key, above its mark %d, was not released from this journal", kind, epoch, round, m.Voted))
		return
	}
	if statement == nil {
		return
	}
	if !sameStatement(recorded, statement, prefix) {
		x.fault(fmt.Sprintf("a decision of kind %d at epoch %d round %d signed by this key differs from the one this journal released", kind, epoch, round))
	}
}

// sameStatement compares two statements; prefix > 0 compares only the first prefix parts of CBOR-encoded statement lists (a vote's statement
// has the endorsed entry as a third part, which the vote message does not carry in comparable form).
func sameStatement(a, b []byte, prefix int) bool {
	if prefix == 0 {
		return bytes.Equal(a, b)
	}
	var pa, pb [][]byte
	if types.Cbor.Unmarshal(a, &pa) != nil || types.Cbor.Unmarshal(b, &pb) != nil || len(pa) < prefix || len(pb) < prefix {
		return false
	}
	for i := 0; i < prefix; i++ {
		if !bytes.Equal(pa[i], pb[i]) {
			return false
		}
	}
	return true
}

// noteOwnVote judges a verified vote by this root's key against the journal.
func (x *ConsensusManager) noteOwnVote(vote *abdrc.VoteMsg) {
	if x.voting == nil || vote == nil || vote.VoteInfo == nil || vote.Author != x.id.String() {
		return
	}
	x.judgeVote(vote.VoteInfo, vote.LedgerCommitInfo)
}

// judgeVote judges a verified vote statement of this root's key, from a vote message or a certificate that carries it.
func (x *ConsensusManager) judgeVote(info *drctypes.RoundInfo, commit *types.UnicitySeal) {
	if !x.ownKeyAt(info.Epoch) {
		return
	}
	cfg, ok := x.recordsDecisions(storage.DecisionVote, info.Epoch)
	if !ok {
		return
	}
	// the recorded statement is [prevote, seal, entry] (domain-bound) or [seal, entry] (a UTB epoch of the first scheme): the parts before
	// the endorsed entry are compared
	var statement []byte
	prefix := 2
	if cfg.Scheme == votesig.SchemeDomainBound {
		pv, seal, _, err := drctypes.DomainBoundStatement(cfg, info, commit, false)
		if err == nil {
			statement, _ = types.Cbor.Marshal([][]byte{pv, seal})
		}
	} else if commit != nil {
		if seal, err := commit.SigBytes(); err == nil {
			statement, _ = types.Cbor.Marshal([][]byte{seal})
			prefix = 1
		}
	}
	x.judgeDecision(storage.DecisionVote, info.Epoch, info.RoundNumber, statement, prefix)
}

// noteOwnTimeout judges a verified timeout by this root's key against the journal.
func (x *ConsensusManager) noteOwnTimeout(tmo *abdrc.TimeoutMsg) {
	if x.voting == nil || tmo == nil || tmo.Timeout == nil || tmo.Author != x.id.String() {
		return
	}
	if !x.ownKeyAt(tmo.Timeout.Epoch) {
		return
	}
	cfg, ok := x.recordsDecisions(storage.DecisionTimeout, tmo.Timeout.Epoch)
	if !ok {
		return
	}
	statement, err := tmo.Preimage(cfg)
	if err != nil {
		statement = nil
	}
	x.judgeDecision(storage.DecisionTimeout, tmo.Timeout.Epoch, tmo.GetRound(), statement, 0)
}

// noteOwnQC judges the vote of this root's key that a verified certificate carries, as a vote message is judged: one for another statement
// than the journal released, or one above the epoch's mark that the journal never released, was made by another instance of the key (the
// home was restored from a copy, or the key is held twice). Votes go to one leader only, so certificates are the main view of a twin.
func (x *ConsensusManager) noteOwnQC(qc *drctypes.QuorumCert) {
	if x.voting == nil || qc == nil || qc.VoteInfo == nil {
		return
	}
	if _, signed := qc.Signatures[x.id.String()]; !signed {
		return
	}
	x.judgeVote(qc.VoteInfo, qc.LedgerCommitInfo)
}

// noteOwnState judges the vote of this root's key that each certificate of a verified recovery state carries: the committed head's own, the
// one its block carries and its commit certificate, and each pending block's. A recovery jump installs these without processing them as live
// certificates, so without this a copy of a custody home that jumps over the rounds its original signed after the copy never sees those
// votes, votes itself, and from then on judges nothing at or below its own new mark: which instance yields is left to which one the network
// stops feeding first (cp-twin, 12-14).
func (x *ConsensusManager) noteOwnState(rsp *abdrc.StateMsg) {
	if x.voting == nil || rsp == nil {
		return
	}
	if h := rsp.CommittedHead; h != nil {
		if h.Block != nil {
			x.noteOwnCarriedQC(h.Block.Qc)
		}
		x.noteOwnCarriedQC(h.Qc)
		x.noteOwnCarriedQC(h.CommitQc)
	}
	for _, b := range rsp.Pending {
		if b != nil {
			x.noteOwnCarriedQC(b.Qc)
		}
	}
}

// noteOwnCarriedQC judges a verified certificate that a recovery state or a reconstruction carried, possibly of an epoch before the one
// installed. An epoch before the journal's admission is not judged: the key signed there in its previous home, whose marks the transfer
// carried only for its own epoch. A journal that already faulted is not judged again: a chunk of passed-over rounds would latch it once per
// certificate.
func (x *ConsensusManager) noteOwnCarriedQC(qc *drctypes.QuorumCert) {
	if x.voting == nil || qc == nil || qc.VoteInfo == nil {
		return
	}
	h, err := x.voting.journal.Header()
	if err != nil || h.State == signerjournal.StateFaulted || qc.VoteInfo.Epoch < h.AdmittedEpoch {
		return
	}
	x.noteOwnQC(qc)
}

// noteOwnProposal judges a verified proposal by this root's key against the journal's proposal reservation: a slot above it, or another block
// at it, was signed by another instance of the key.
func (x *ConsensusManager) noteOwnProposal(p *abdrc.ProposalMsg) {
	if x.voting == nil || p == nil || p.Block == nil || p.Block.Author != x.id.String() {
		return
	}
	epoch, round := p.Block.Epoch, p.Block.Round
	if !x.ownKeyAt(epoch) {
		return
	}
	r, err := x.voting.journal.ProposalReservation()
	if err != nil {
		return
	}
	if !r.Covers(epoch, round) {
		x.fault(fmt.Sprintf("a proposal at epoch %d round %d signed by this key is above the journal's reservation (epoch %d round %d)", epoch, round, r.Epoch, r.Round))
		return
	}
	if r.Epoch == epoch && r.Round == round && r.Hash != ([32]byte{}) {
		h, err := p.Block.Hash(gocrypto.SHA256)
		if err == nil && !bytes.Equal(h, r.Hash[:]) {
			x.fault(fmt.Sprintf("a proposal at epoch %d round %d signed by this key differs from the one the journal reserved", epoch, round))
		}
	}
}

// custodySelfCheck judges, before the session's first signature, every statement of this key that the root's own retained, verified
// certificates and blocks carry: a home restored from a copy after the original went on signing holds certificates of its votes above the
// restored marks, and faults here instead of at the first new certificate. It does not wait for anything: on a stalled chain it judges what
// the store holds and returns.
func (x *ConsensusManager) custodySelfCheck() {
	if x.voting == nil {
		return
	}
	store := x.blockStore()
	if store == nil {
		return
	}
	for _, qc := range store.RetainedQCs() {
		x.noteOwnQC(qc)
	}
	root, err := store.Block(store.CommittedRound())
	if err == nil && root != nil && root.BlockData != nil {
		x.noteOwnProposal(&abdrc.ProposalMsg{Block: root.BlockData})
	}
}
