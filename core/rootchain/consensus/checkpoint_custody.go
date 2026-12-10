package consensus

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/unicitynetwork/bft-core/core/logger"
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
// sign in. This file is the gate in front of the key: the custody signer is the only signer such a root has, so a proposal, a vote, a timeout,
// a consensus endorsement and every direct use of the signer pass the same checks, and a restart opens nothing else.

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
// otherwise the duty that is not. PR 2's duty report (CheckpointDuties) satisfies it; a root without one keeps voting closed.
type DutyCompleteness interface {
	DutiesComplete(epoch, round uint64) error
}

// CheckpointCustody is the signer custody of a checkpoint-started root: its open journal and the consensus key the journal holds custody of.
type CheckpointCustody struct {
	Journal *signerjournal.Journal
	Key     abcrypto.Signer
	// Duties is the duty completeness of the committed head; nil keeps voting closed.
	Duties DutyCompleteness
}

// WithCheckpointCustody lets a checkpoint-started root sign through the voting gate. Without it such a root follows and signs nothing.
func WithCheckpointCustody(c CheckpointCustody) Option {
	return func(o *Optional) { o.Custody = &c }
}

// checkpointVotingGenerations names, as comma-separated hex UTB genesis entry IDs, the generations this build may sign in from a checkpoint
// start. It is empty in every production package; a qualification build sets it with
// -ldflags "-X github.com/unicitynetwork/bft-core/core/rootchain/consensus.checkpointVotingGenerations=<id>[,<id>]".
var checkpointVotingGenerations = ""

// CheckpointVotingPermitted reports whether this build may sign from a checkpoint start in the generation.
func CheckpointVotingPermitted(generation [32]byte) bool {
	for _, id := range strings.Split(checkpointVotingGenerations, ",") {
		raw, err := hex.DecodeString(strings.TrimPrefix(strings.TrimSpace(id), "0x"))
		if err == nil && len(raw) == 32 && [32]byte(raw) == generation {
			return true
		}
	}
	return false
}

// dutyRecheck bounds how long a duty report at one committed head is reused: the report is derived again for a new epoch, after a failure,
// and at most this often otherwise.
const dutyRecheck = 10 * time.Second

// votingGate decides, for one checkpoint-started root, whether it may sign now.
type votingGate struct {
	journal   *signerjournal.Journal
	binding   signerjournal.Binding
	trust     *trustbase.TrustBaseStore
	installed func() uint64
	committed func() (epoch, round uint64)
	duties    DutyCompleteness

	mu        sync.Mutex
	dutyEpoch uint64
	dutyAt    time.Time
	dutyErr   error
}

// custody is the part of the gate that does not depend on the chain: the journal is usable, the build permits the generation and the gate is
// on for it.
func (g *votingGate) custody() (signerjournal.Header, error) {
	h, err := g.journal.Header()
	if err != nil {
		return h, closed(PrereqCustody, "%v", err)
	}
	if err := h.Usable(); err != nil {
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

// suffixAndDuties checks that the root executes the epoch it signs in and that its duties are reconstructed at the committed head.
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
	g.mu.Lock()
	defer g.mu.Unlock()
	// a report is reused within one epoch: a complete one for dutyRecheck, an incomplete one for a fifth of it (the derivation is bounded
	// but not free, and the gate is asked every round)
	valid := dutyRecheck
	if g.dutyErr != nil {
		valid = dutyRecheck / 5
	}
	if g.dutyEpoch != epoch || g.dutyAt.IsZero() || time.Since(g.dutyAt) >= valid {
		g.dutyEpoch, g.dutyAt, g.dutyErr = epoch, time.Now(), g.duties.DutiesComplete(epoch, round)
	}
	if g.dutyErr != nil {
		return closed(PrereqDuties, "%v", g.dutyErr)
	}
	return nil
}

// admitVote is every prerequisite of a consensus signature in the epoch: a proposal, vote, timeout or endorsement.
func (g *votingGate) admitVote(epoch uint64) error {
	h, err := g.custody()
	if err != nil {
		return err
	}
	latest, _, err := g.journal.LatestMarks()
	if err != nil {
		return closed(PrereqCustody, "%v", err)
	}
	if epoch < latest || epoch < h.AdmittedEpoch {
		return closed(PrereqHistory, "epoch %d is below the key's signing history (epoch %d)", epoch, max(latest, h.AdmittedEpoch))
	}
	if err := g.member(epoch); err != nil {
		return err
	}
	if h.Mode == signerjournal.ModeFirstUse && epoch <= h.AdmittedEpoch {
		return closed(PrereqAdmission, "a first-use key admitted at epoch %d signs from a later epoch", h.AdmittedEpoch)
	}
	return g.suffixAndDuties(epoch)
}

// admitReadiness is the prerequisite of the candidate-bound readiness receipt: custody, the generation's permission and the gate, and a root
// that executes its installed epoch with its duties reconstructed. Membership is not required: the receipt is the joiner's, in its own
// signing domain, and grants no vote.
func (g *votingGate) admitReadiness() error {
	if _, err := g.custody(); err != nil {
		return err
	}
	return g.suffixAndDuties(g.installed())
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
	vote, readiness := g.admitVote(g.installed()), g.admitReadiness()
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

// custodySigner is the only signer of a checkpoint-started root. Every call is admitted by the gate, reserved in the journal before the key is
// called, and recorded before the signature is returned; identical bytes signed and recorded before get the recorded signature back.
type custodySigner struct {
	key     abcrypto.Signer
	journal *signerjournal.Journal
	admit   func() (epoch uint64, err error)
}

const (
	rawBytesDomain = "unicity/root-signer/bytes/1"
	rawHashDomain  = "unicity/root-signer/hash/1"
)

func rawDigest(domain string, data []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte(domain))
	h.Write([]byte{0})
	h.Write(data)
	return [32]byte(h.Sum(nil))
}

func (s *custodySigner) sign(domain string, data []byte, sign func([]byte) ([]byte, error)) ([]byte, error) {
	epoch, err := s.admit()
	if err != nil {
		return nil, err
	}
	digest := rawDigest(domain, data)
	recorded, err := s.journal.ReserveRaw(digest, epoch)
	if err != nil {
		return nil, fmt.Errorf("reserving the signature: %w", err)
	}
	if recorded != nil {
		return recorded, nil
	}
	sig, err := sign(data)
	if err != nil {
		return nil, err
	}
	if err := s.journal.RecordRaw(digest, sig); err != nil {
		return nil, fmt.Errorf("recording the signature: %w", err)
	}
	return sig, nil
}

func (s *custodySigner) SignBytes(data []byte) ([]byte, error) {
	return s.sign(rawBytesDomain, data, s.key.SignBytes)
}

func (s *custodySigner) SignHash(hash []byte) ([]byte, error) {
	return s.sign(rawHashDomain, hash, s.key.SignHash)
}

// MarshalPrivateKey refuses: a key in custody never leaves through the signer.
func (s *custodySigner) MarshalPrivateKey() ([]byte, error) {
	return nil, errors.New("a key in signer custody cannot be exported")
}

func (s *custodySigner) Verifier() (abcrypto.Verifier, error) { return s.key.Verifier() }

// custodyRoot is what the custody safety store needs of the root store.
type custodyRoot interface {
	SafetyStorage
	DecisionStorage
	ProposalStorage
	ReadEpochAnchorSafety() (*drctypes.EpochAnchor, error)
}

// custodySafetyStore is the safety storage of a checkpoint-started root. The journal is authoritative and outside the replaceable root store:
// every read takes the higher of the two, every write reaches the journal first, and a decision the journal refuses is never released. The
// root store's records stay as they are for the paths that read them.
type custodySafetyStore struct {
	root    custodyRoot
	journal *signerjournal.Journal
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

func (s *custodySafetyStore) SetHighestQcRound(qcRound, votedRound uint64) error {
	epoch, err := s.epoch()
	if err != nil {
		return err
	}
	if err := s.journal.Raise(epoch, votedRound, qcRound, nil); err != nil {
		return err
	}
	return s.root.SetHighestQcRound(qcRound, votedRound)
}

func (s *custodySafetyStore) SignedDecision(kind storage.DecisionKind, epoch, round uint64) (statement, message []byte, err error) {
	statement, message, err = s.journal.SignedDecision(signerjournal.DecisionKind(kind), epoch, round)
	if err != nil || statement != nil {
		return statement, message, err
	}
	return s.root.SignedDecision(kind, epoch, round)
}

func (s *custodySafetyStore) RecordSignedDecision(kind storage.DecisionKind, epoch, round uint64, statement, message []byte) error {
	if err := s.journal.RecordSignedDecision(signerjournal.DecisionKind(kind), epoch, round, statement, message); err != nil {
		if errors.Is(err, signerjournal.ErrDecisionConflict) {
			return fmt.Errorf("%w: %w", storage.ErrDecisionConflict, err)
		}
		return err
	}
	return s.root.RecordSignedDecision(kind, epoch, round, statement, message)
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

// checkpointCustodyOf checks the custody against this root — the journal's binding is this deployment, this identity, this key and this
// home — and returns the gate, the custody signer and the custody safety store the manager signs through.
func checkpointCustodyOf(c CheckpointCustody, nodeID string, network types.NetworkID, rcDB, store any, trust *trustbase.TrustBaseStore,
	utb *utbstore.Store, installed func() uint64, committed func() (uint64, uint64),
) (*votingGate, abcrypto.Signer, SafetyStorage, error) {
	if c.Journal == nil || c.Key == nil {
		return nil, nil, nil, errors.New("signer custody needs its journal and its key")
	}
	if utb == nil {
		return nil, nil, nil, errors.New("signer custody needs the UTB store that names the generation")
	}
	genesis, err := utb.Entry(utb.GenesisEpoch())
	if err != nil {
		return nil, nil, nil, fmt.Errorf("the generation's UTB genesis entry: %w", err)
	}
	generation, err := genesis.EntryID()
	if err != nil {
		return nil, nil, nil, fmt.Errorf("the generation's UTB genesis entry: %w", err)
	}
	verifier, err := c.Key.Verifier()
	if err != nil {
		return nil, nil, nil, fmt.Errorf("invalid root validator signing key: %w", err)
	}
	key, err := verifier.MarshalPublicKey()
	if err != nil {
		return nil, nil, nil, err
	}
	binding := signerjournal.Binding{Network: network, Generation: generation, NodeID: nodeID, Key: key}
	h, err := c.Journal.Header()
	if err != nil {
		return nil, nil, nil, err
	}
	if !h.Binding.Equal(binding) {
		return nil, nil, nil, fmt.Errorf("%w: the journal is not this root's", signerjournal.ErrBinding)
	}
	homed, ok := rcDB.(interface{ HomeID() ([32]byte, error) })
	if !ok {
		return nil, nil, nil, errors.New("signer custody needs a root store with a home identity")
	}
	home, err := homed.HomeID()
	if err != nil {
		return nil, nil, nil, err
	}
	if h.Home != home {
		return nil, nil, nil, fmt.Errorf("%w: the journal belongs to another root home", signerjournal.ErrBinding)
	}
	root, ok := store.(custodyRoot)
	if !ok {
		return nil, nil, nil, errors.New("signer custody needs the root store's safety records")
	}
	gate := &votingGate{journal: c.Journal, binding: binding, trust: trust, installed: installed, committed: committed, duties: c.Duties}
	signer := &custodySigner{key: c.Key, journal: c.Journal, admit: func() (uint64, error) {
		epoch := installed()
		return epoch, gate.admitVote(epoch)
	}}
	return gate, signer, &custodySafetyStore{root: root, journal: c.Journal}, nil
}

// ReadinessSigner is the root key for the candidate-bound readiness receipt and its support commitments: it signs only while the readiness
// prerequisites hold (custody, the generation's permission and gate, an executing root with its duties reconstructed) and records every
// signature in the journal like any other. Nil for a root without signer custody.
func (x *ConsensusManager) ReadinessSigner() abcrypto.Signer {
	if x.voting == nil {
		return nil
	}
	s, ok := x.safety.signer.(*custodySigner)
	if !ok {
		return nil
	}
	return &custodySigner{key: s.key, journal: s.journal, admit: func() (uint64, error) {
		return x.InstalledRootEpoch(), x.voting.admitReadiness()
	}}
}

// CheckpointVoting reports a checkpoint-started root's signing: nil for a root without signer custody.
func (x *ConsensusManager) CheckpointVoting() *VotingStatus {
	if x.voting == nil {
		return nil
	}
	s := x.voting.status()
	return &s
}

// checkpointSilent reports whether this root takes no part in the consensus rounds: a checkpoint-started root does not propose, vote or time
// out while it has no signer custody or its voting gate is closed for the installed epoch. It keeps following either way.
func (x *ConsensusManager) checkpointSilent() bool {
	if !x.IsCheckpointFollower() {
		return false
	}
	return x.voting == nil || x.voting.admitVote(x.InstalledRootEpoch()) != nil
}

// TransferSigningState is a root store's fenced signing state in the form a transfer package carries it.
func TransferSigningState(st storage.SigningState) signerjournal.SigningState {
	out := signerjournal.SigningState{Epoch: st.Epoch, Marks: signerjournal.Marks{Voted: st.HighestVotedRound, QCRound: st.HighestQcRound},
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

// FirstUseAdmissible checks that no verified roster from the genesis epoch through the installed epoch names the key, under any identity.
// Absence of a published vote proves nothing; presence in a roster is what makes a key previously active.
func FirstUseAdmissible(trust *trustbase.TrustBaseStore, key []byte, through uint64) error {
	if through == 0 {
		return errors.New("first-use custody is checked against an installed epoch")
	}
	for epoch := uint64(1); epoch <= through; epoch++ {
		tb, err := trust.GetByEpoch(epoch)
		if err != nil {
			return fmt.Errorf("the verified roster of epoch %d: %w", epoch, err)
		}
		for _, n := range tb.RootNodes {
			if bytes.Equal(n.SigKey, key) {
				return fmt.Errorf("%w: epoch %d names it as %s", ErrKeyPreviouslyActive, epoch, n.NodeID)
			}
		}
	}
	return nil
}

// noteOwnSignature latches the journal's fault when a verified vote or timeout signed by this root's key arrives that the journal never
// released: another instance holds the key, or the journal was rolled back. Either way this instance must sign nothing more. Only epochs
// whose signing records every decision of the kind are judged (a scheme 2 timeout; a vote of a scheme 2 or UTB epoch).
func (x *ConsensusManager) noteOwnSignature(kind storage.DecisionKind, epoch, round uint64, author string) {
	if x.voting == nil || author != x.id.String() {
		return
	}
	cfg, err := x.trustBaseStore.SigningConfig(epoch)
	if err != nil {
		return
	}
	recorded := cfg.Scheme == votesig.SchemeDomainBound || (kind == storage.DecisionVote && cfg.UTB)
	if !recorded {
		return
	}
	statement, _, err := x.voting.journal.SignedDecision(signerjournal.DecisionKind(kind), epoch, round)
	if err != nil || statement != nil {
		return
	}
	cause := fmt.Sprintf("a decision of kind %d at epoch %d round %d signed by this key was not released from this journal: another instance holds the key or the journal was rolled back", kind, epoch, round)
	if err := x.voting.journal.Fault(cause); err != nil {
		x.log.Error("latching the signer journal's fault failed", logger.Error(err))
		return
	}
	x.log.Error("signer custody faulted: this root signs nothing more", "cause", cause)
}

// CustodySigner is a checkpoint-started root's gated consensus signer, for the services that sign as a member of the installed committee; nil
// for a root without signer custody.
func (x *ConsensusManager) CustodySigner() abcrypto.Signer {
	if x.voting == nil {
		return nil
	}
	if s, ok := x.safety.signer.(*custodySigner); ok {
		return s
	}
	return nil
}
