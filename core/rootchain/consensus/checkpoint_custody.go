package consensus

import (
	"bytes"
	"cmp"
	gocrypto "crypto"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"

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
	PrereqInstall    = "install"    // no recovered state is being installed: until it is in place, the gate would judge the head it replaces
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
	// readFault holds, in tests only, a function that fails the journal reads of one judgment path (custodyRead). The holder is shared by the
	// gate's copies (checkpointVotingAt)
	readFault *atomic.Pointer[func(site string) error]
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
	// installing is set from before a recovered head is written until its store replaces the one the gate reads (nil in some tests); shared by
	// the gate's copies like readFault
	installing *atomic.Bool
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

type signingScope uint8

const (
	requireApplied signingScope = iota
	ordinaryConsensus
)

// suffixAndDuties checks that the root executes the epoch it signs in and that its duties are reconstructed at the exact committed head.
func (g *votingGate) suffixAndDuties(epoch uint64, scope signingScope) error {
	if installed := g.installed(); installed != epoch {
		return closed(PrereqSuffix, "installed epoch %d, signing epoch %d", installed, epoch)
	}
	committedEpoch, round := g.committed()
	if committedEpoch != epoch {
		return closed(PrereqSuffix, "the committed head is in epoch %d, signing epoch %d", committedEpoch, epoch)
	}
	if g.installing != nil && g.installing.Load() {
		return closed(PrereqInstall, "installing a recovered state")
	}
	if g.duties == nil {
		return closed(PrereqDuties, "no duty reconstruction is available")
	}
	// the answer is of exactly this committed position; the manager's own derives it off the signing path and never blocks for long
	if err := g.duties.DutiesComplete(committedEpoch, round); err != nil {
		if _, pending := err.(pendingApplication); scope == ordinaryConsensus && pending {
			return nil
		}
		return closed(PrereqDuties, "%v", err)
	}
	return nil
}

// setInstalling closes the gate while a recovered state is installed, and opens it again. The recovered head and the replay gap it leaves are
// written before the store in memory is replaced. In between the gate would judge the old head, whose duties are complete, and a signer outside
// the consensus loop (an operator request, the handoff service) could sign over a gap that is already recorded. A root without a gate has
// nothing to close.
func (g *votingGate) setInstalling(on bool) {
	if g != nil && g.installing != nil {
		g.installing.Store(on)
	}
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
	return g.admitMemberSignature(epoch, ordinaryConsensus)
}

func (g *votingGate) admitMemberSignature(epoch uint64, scope signingScope) error {
	if g.refuse != nil {
		if err := g.refuse(epoch); err != nil {
			return err
		}
	}
	return g.admitMember(epoch, scope)
}

// admitVote checks voter eligibility. Independent signatures also require the applied prefix at the journal.
func (g *votingGate) admitVote(epoch uint64) error {
	return g.admitMember(epoch, ordinaryConsensus)
}

func (g *votingGate) admitMember(epoch uint64, scope signingScope) error {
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
	if err := g.suffixAndDuties(epoch, scope); err != nil {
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
	return epoch, g.suffixAndDuties(epoch, requireApplied)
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

// The generic signer requires application, including for operator statements
// and independent endorsements. Reserved proposals, votes, timeouts and
// verified shard forwards use ordinaryConsensus. The journal runs the
// selected admission even when returning a stored signature.
func (g *votingGate) signer(scope signingScope) *custodySigner {
	return &custodySigner{journal: g.journal, admit: func() (uint64, error) {
		epoch := g.installed()
		return epoch, g.admitMemberSignature(epoch, scope)
	}}
}

// custodySigner is never handed out of this package.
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
	PeekSigningSummary(audit bool) (storage.SigningState, error)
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
	// roundTC is the timeout certificate the current round was entered by (storage.RoundCertStore), under mu
	roundTC *drctypes.TimeoutCert
}

func (s *custodySafetyStore) StageRoundTC(tc *drctypes.TimeoutCert) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.roundTC = tc
	if root, ok := s.root.(storage.RoundCertStore); ok {
		root.StageRoundTC(tc)
	}
}

// leadingTC is the staged certificate if it led into this round.
func (s *custodySafetyStore) leadingTC(epoch, round uint64) *drctypes.TimeoutCert {
	if tc := s.roundTC; tc != nil && tc.Timeout != nil && tc.Timeout.Epoch == epoch && isConsecutive(round, tc.GetRound()) {
		return tc
	}
	return nil
}

func (s *custodySafetyStore) encodedLeadingTC(epoch, round uint64) ([]byte, error) {
	tc := s.leadingTC(epoch, round)
	if tc == nil {
		return nil, nil
	}
	return types.Cbor.Marshal(tc)
}

// RoundTC is the later one of the two stores' certificates. If one of them cannot be read it returns the other one with the error.
func (s *custodySafetyStore) RoundTC() (tc *drctypes.TimeoutCert, _ error) {
	raw, err := s.journal.RoundTC()
	if err == nil && raw != nil {
		err = types.Cbor.Unmarshal(raw, &tc)
	}
	if err != nil {
		tc, err = nil, fmt.Errorf("the signer journal's timeout certificate: %w", err)
	}
	if root, ok := s.root.(storage.RoundCertStore); ok {
		other, rootErr := root.RoundTC()
		err = errors.Join(err, rootErr)
		if laterTC(other, tc) {
			tc = other
		}
	}
	return tc, err
}

func laterTC(a, b *drctypes.TimeoutCert) bool {
	if a == nil || a.Timeout == nil || b == nil || b.Timeout == nil {
		return a != nil && a.Timeout != nil
	}
	return cmp.Or(cmp.Compare(a.Timeout.Epoch, b.Timeout.Epoch), cmp.Compare(a.Timeout.Round, b.Timeout.Round)) > 0
}

// LastTimeout is the timeout the journal holds for the round of its mark, nil if there is none. The root store can lack it: the journal is
// written first, and a home can be given a new root store.
func (s *custodySafetyStore) LastTimeout() (*abdrc.TimeoutMsg, error) {
	epoch, err := s.epoch()
	if err != nil {
		return nil, err
	}
	m, err := s.journal.Marks(epoch)
	if err != nil {
		return nil, err
	}
	_, raw, err := s.journal.SignedDecision(signerjournal.DecisionTimeout, epoch, m.Voted)
	if err != nil || raw == nil {
		return nil, err
	}
	var msg abdrc.TimeoutMsg
	if err := types.Cbor.Unmarshal(raw, &msg); err != nil {
		return nil, fmt.Errorf("decoding the journal's timeout of round %d: %w", m.Voted, err)
	}
	return &msg, nil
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

func (s *custodySafetyStore) GetHighestVotedRound() (uint64, error) {
	epoch, err := s.epoch()
	if err != nil {
		return 0, err
	}
	m, err := s.journal.Marks(epoch)
	if err != nil {
		return 0, err
	}
	root, err := s.root.GetHighestVotedRound()
	if err != nil {
		return 0, err
	}
	return max(root, m.Voted), nil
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
	tc, err := s.encodedLeadingTC(epoch, round)
	if err != nil {
		return err
	}
	if err := s.journal.RaiseMarks(epoch, signerjournal.MarkRaise{Voted: round, TC: tc}); err != nil {
		return err
	}
	if err := s.root.SetHighestVotedRound(round); err != nil {
		return uncertainWrite("persisting voting rounds", err)
	}
	return nil
}

func (s *custodySafetyStore) GetHighestQcRound() (uint64, error) {
	epoch, err := s.epoch()
	if err != nil {
		return 0, err
	}
	m, err := s.journal.Marks(epoch)
	if err != nil {
		return 0, err
	}
	root, err := s.root.GetHighestQcRound()
	if err != nil {
		return 0, err
	}
	return max(root, m.QCRound), nil
}

// PeekSigningState reports the signing state of both stores with their errors: the journal's marks are authoritative and outside the replaceable
// root store, and the retained messages are the root store's. Nothing is substituted for a read that failed, so a start that cannot read the marks
// stays fenced instead of comparing a certificate with a default.
func (s *custodySafetyStore) PeekSigningState() (storage.SigningState, error) {
	return s.peekSigningState(s.root.PeekSigningState)
}

func (s *custodySafetyStore) PeekSigningSummary(audit bool) (storage.SigningState, error) {
	if !audit {
		return s.peekSigningState(func() (storage.SigningState, error) { return s.root.PeekSigningSummary(false) })
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	root, err := s.root.PeekSigningSummary(true)
	if err != nil {
		return root, err
	}
	epoch, err := s.epoch()
	if err != nil || epoch != root.Epoch {
		return storage.SigningState{}, errors.Join(errors.New("root signing epoch changed during admission"), err)
	}
	marks, rows, err := s.journal.MarkedDecisions(epoch)
	if err != nil {
		if errors.Is(err, signerjournal.ErrCorrupt) {
			return storage.SigningState{}, fmt.Errorf("%w: %v", storage.ErrCorruptDecision, err)
		}
		return storage.SigningState{}, err
	}
	root.HighestVotedRound = max(root.HighestVotedRound, marks.Voted)
	for _, row := range rows {
		root.Decisions = append(root.Decisions, storage.RecordedDecision{Kind: storage.DecisionKind(row.Kind), Epoch: epoch, Round: marks.Voted, Statement: row.Statement, Message: row.Message})
	}
	return root, nil
}

func (s *custodySafetyStore) peekSigningState(read func() (storage.SigningState, error)) (storage.SigningState, error) {
	epoch, err := s.epoch()
	if err != nil {
		return storage.SigningState{}, err
	}
	m, err := s.journal.Marks(epoch)
	if err != nil {
		return storage.SigningState{}, fmt.Errorf("reading the signer journal's marks of epoch %d: %w", epoch, err)
	}
	root, err := read()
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
	tc, err := s.encodedLeadingTC(epoch, votedRound)
	if err != nil {
		return err
	}
	if err := s.journal.RaiseMarks(epoch, signerjournal.MarkRaise{Voted: votedRound, QCRound: qcRound, TC: tc}); err != nil {
		return err
	}
	if err := s.root.SetHighestQcRound(qcRound, votedRound); err != nil {
		return uncertainWrite("persisting voting rounds", err)
	}
	return nil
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

// comparedDecision is the continuity comparison's indexed read. The local
// copy must still have readable framing when present, as it did under the
// full-store check. A journal commit can precede the local write, so absence
// is allowed. The journal's statement and message remain authoritative.
func (s *custodySafetyStore) comparedDecision(kind storage.DecisionKind, epoch, round uint64) ([]byte, []byte, error) {
	localStatement, localMessage, err := s.root.SignedDecision(kind, epoch, round)
	if err != nil {
		return nil, nil, err
	}
	statement, message, err := s.journal.SignedDecision(signerjournal.DecisionKind(kind), epoch, round)
	if err != nil || statement != nil {
		return statement, message, err
	}
	return localStatement, localMessage, nil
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
		return nil, uncertainWrite("recording the journal decision", err)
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
	tc, err := s.encodedLeadingTC(epoch, round)
	if err != nil {
		return nil, err
	}
	raises := []signerjournal.MarkRaise{{Voted: marks.Voted, QCRound: marks.QCRound, TC: tc}}
	if kind == storage.DecisionVote && marks.Lock != nil && marks.Lock.VoteInfo != nil {
		raw, err := types.Cbor.Marshal(marks.Lock)
		if err != nil {
			return nil, err
		}
		raises = append(raises, signerjournal.MarkRaise{QCRound: marks.Lock.GetRound(), QC: raw})
	}
	prior, _, err := s.journal.SignedDecision(signerjournal.DecisionKind(kind), epoch, round)
	if err != nil {
		return nil, err
	}
	recorded, err := s.journal.RecordSignedDecisionRaising(signerjournal.DecisionKind(kind), epoch, round, statement, message, raises...)
	if err != nil {
		if errors.Is(err, signerjournal.ErrDecisionConflict) {
			return nil, fmt.Errorf("%w: %w", storage.ErrDecisionConflict, err)
		}
		return nil, err
	}
	return s.mirrorDecision(kind, epoch, round, statement, recorded, marks.QCRound, marks.Voted, prior != nil)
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
	in.LastTC = s.leadingTC(epoch, round)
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
	var prior []byte
	if epoch == current {
		prior, _, err = s.journal.SignedDecision(signerjournal.DecisionKind(kind), epoch, round)
		if err != nil {
			return nil, err
		}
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
			return nil, uncertainWrite("recording the journal decision", err)
		}
		return recorded, nil
	}
	return s.mirrorDecision(kind, epoch, round, statement, recorded, qcRound, round, prior != nil)
}

type journalMirror interface {
	MirrorJournalDecision(j *signerjournal.Journal, kind storage.DecisionKind, epoch, round, qcRound, votedRound uint64) error
}

// mirrorDecision runs under mu after the journal approved this exact statement.
// Only a slot already in the journal before this call can repair a lagging root.
func (s *custodySafetyStore) mirrorDecision(kind storage.DecisionKind, epoch, round uint64, statement, recorded []byte, qcRound, votedRound uint64, prior bool) ([]byte, error) {
	if m, ok := s.root.(journalMirror); prior && ok {
		if err := m.MirrorJournalDecision(s.journal, kind, epoch, round, qcRound, votedRound); err != nil {
			return nil, uncertainWrite("recording the journal decision", err)
		}
		return recorded, nil
	}
	var err error
	if r, ok := s.root.(RoundsDecisionStorage); ok {
		if _, err := r.RecordSignedDecisionWithRounds(kind, epoch, round, statement, recorded, qcRound, votedRound); err != nil {
			return nil, uncertainWrite("recording the journal decision", err)
		}
		return recorded, nil
	}
	if _, err := s.root.RecordSignedDecision(kind, epoch, round, statement, recorded); err != nil {
		return nil, uncertainWrite("recording the journal decision", err)
	}
	if kind == storage.DecisionVote {
		err = s.root.SetHighestQcRound(qcRound, votedRound)
	} else {
		err = s.root.SetHighestVotedRound(votedRound)
	}
	if err != nil {
		return nil, uncertainWrite("recording the journal decision", err)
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
		anchor: root.ReadEpochAnchorSafety, duties: c.Duties, readFault: &atomic.Pointer[func(string) error]{}, installing: &atomic.Bool{}}
	return gate, gate.signer(requireApplied), &custodySafetyStore{root: root, journal: c.Journal}, nil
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

// VerifyTransferRoundTC checks the certificate against the verified epoch and its anchor.
func VerifyTransferRoundTC(tc *drctypes.TimeoutCert, trust *trustbase.TrustBaseStore, anchor *drctypes.EpochAnchor) error {
	if err := validateTimeoutCertParent(tc, anchor); err != nil {
		return err
	}
	return tc.Verify(trust)
}

// TransferSigningState is a root store's fenced signing state in the form a transfer package carries it.
func TransferSigningState(st storage.SigningState) signerjournal.SigningState {
	out := signerjournal.SigningState{Epoch: st.Epoch, RoundTC: st.RoundTC, Marks: signerjournal.Marks{Voted: st.HighestVotedRound, QCRound: st.HighestQcRound, QC: st.HighQC},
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

// errCustodyIncomplete is a judgment of this key's statements that did not finish: the journal could not be read, or a confirmed conflict could
// not be recorded. It is never a completed check. The work that carried the statements (an install, a staged reconstruction, a message) is held
// and comes back, and a conflict that could not be recorded has already closed this instance's signing (signerjournal.Journal.Fault).
var errCustodyIncomplete = errors.New("the signer custody judgment did not complete")

// custodyRead is the start of every judgment's reading of the journal: site names the path, so that a test can fail one path's reads. It is nil
// in production.
func (g *votingGate) custodyRead(site string) error {
	if g.readFault == nil {
		return nil
	}
	if f := g.readFault.Load(); f != nil {
		return (*f)(site)
	}
	return nil
}

// incomplete wraps a failure that left a judgment unfinished.
func incomplete(format string, args ...any) error {
	return fmt.Errorf("%w: %s", errCustodyIncomplete, fmt.Sprintf(format, args...))
}

// fault latches the journal's fault: another instance holds the key, or the journal was restored. This instance signs nothing more. A fault the
// journal could not record still closes this instance's signing and stays pending in the journal (signerjournal.Journal.Fault): the judgment
// is incomplete (the caller holds the work that carried the evidence), and every later judgment writes the pending fault first (custodyStart).
func (x *ConsensusManager) fault(cause string) error {
	if err := x.voting.custodyRead("fault"); err != nil {
		return incomplete("the fault %q: %v", cause, err)
	}
	if err := x.voting.journal.Fault(cause); err != nil {
		x.log.Error("recording the signer journal's fault failed: this instance signs nothing, and the next custody judgment records the fault again",
			"cause", cause, logger.Error(err))
		return incomplete("the fault %q was not recorded: %v", cause, err)
	}
	x.log.Error("signer custody faulted: this root signs nothing more", "cause", cause)
	return nil
}

// custodyStart begins a judgment of the path site. A fault an earlier judgment confirmed but the journal could not record is written first
// (signerjournal.Journal.RetryFault): done is then true, and err is nil once the fault is durable (a faulted journal has nothing more to judge)
// or the incomplete judgment if it is still not. The judgment's own reads cannot do this: the journal refuses them while its fault is pending.
func (x *ConsensusManager) custodyStart(site string) (done bool, err error) {
	if err := x.voting.custodyRead(site); err != nil {
		return true, incomplete("%v", err)
	}
	pending, err := x.voting.journal.RetryFault()
	if !pending {
		return false, nil
	}
	if err != nil {
		x.log.Error("recording the signer journal's pending fault failed: this instance signs nothing, and the next custody judgment retries",
			logger.Error(err))
		return true, incomplete("the pending fault was not recorded: %v", err)
	}
	x.log.Error("signer custody faulted: the pending fault is recorded, this root signs nothing more")
	return true, nil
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
// below the epoch it was admitted at: no instance of a newly generated key signed there. An epoch without a verified roster is not judged.
func (x *ConsensusManager) ownKeyAt(epoch uint64) (bool, error) {
	tb, err := x.trustBaseStore.GetByEpoch(epoch)
	if err != nil || tb == nil {
		return false, nil
	}
	h, err := x.voting.journal.Header()
	if err != nil {
		return false, incomplete("the journal header: %v", err)
	}
	if h.Mode == signerjournal.ModeFirstUse && epoch <= h.AdmittedEpoch {
		return false, nil
	}
	key := x.voting.journal.PublicKey()
	for _, n := range tb.GetRootNodes() {
		if n != nil && n.NodeID == x.id.String() {
			return bytes.Equal(n.SigKey, key), nil
		}
	}
	return false, nil
}

// unreleased judges a statement of this key at a slot the journal holds no decision for. Above the epoch's mark it was made by another instance
// (the journal records every decision, and raises the mark with it, before the signature leaves), and latches the fault. At or below the mark
// it is not judged: the record may predate the history the journal holds. Neither is an epoch before the journal's admission: the key signed
// there in its previous home, and the transfer carried the marks of its own epoch only (a decision it did carry is compared all the same).
func (x *ConsensusManager) unreleased(kind storage.DecisionKind, epoch, round uint64) error {
	h, err := x.voting.journal.Header()
	if err != nil {
		return incomplete("the journal header: %v", err)
	}
	if epoch < h.AdmittedEpoch {
		return nil
	}
	m, err := x.voting.journal.Marks(epoch)
	if err != nil {
		return incomplete("the marks of epoch %d: %v", epoch, err)
	}
	if round <= m.Voted {
		return nil
	}
	return x.fault(fmt.Sprintf("a decision of kind %d at epoch %d round %d signed by this key, above its mark %d, was not released from this journal", kind, epoch, round, m.Voted))
}

// judgeTimeout compares a verified timeout of this root's key with the journal: another statement than the recorded one, or an unreleased one
// above the mark, latches the fault.
func (x *ConsensusManager) judgeTimeout(epoch, round uint64, statement []byte) error {
	recorded, _, err := x.voting.journal.SignedDecision(signerjournal.DecisionTimeout, epoch, round)
	if err != nil {
		return incomplete("the timeout decision of epoch %d round %d: %v", epoch, round, err)
	}
	if recorded == nil {
		return x.unreleased(storage.DecisionTimeout, epoch, round)
	}
	if statement != nil && !bytes.Equal(recorded, statement) {
		return x.fault(fmt.Sprintf("a decision of kind %d at epoch %d round %d signed by this key differs from the one this journal released", storage.DecisionTimeout, epoch, round))
	}
	return nil
}

// judgeVote compares the statement of a vote this root's key verifiably made with the journal. theirs is the statement this key's own
// signatures authenticate (attestedStatement for a certificate, messageStatement for a vote message), compared part by part with the recorded
// one, as the signing-continuity cross-check compares a retained one: an endorsement the evidence does not attest is not compared.
func (x *ConsensusManager) judgeVote(cfg votesig.Config, epoch, round uint64, theirs voteStatement) error {
	recorded, _, err := x.voting.journal.SignedDecision(signerjournal.DecisionVote, epoch, round)
	if err != nil {
		return incomplete("the vote decision of epoch %d round %d: %v", epoch, round, err)
	}
	if recorded == nil {
		return x.unreleased(storage.DecisionVote, epoch, round)
	}
	ours, err := recordedVoteStatement(cfg, recorded)
	if err != nil {
		return x.fault(fmt.Sprintf("the vote this journal recorded at epoch %d round %d cannot be read: %v", epoch, round, err))
	}
	if part := ours.differs(theirs); part != "" {
		return x.fault(fmt.Sprintf("a decision of kind %d at epoch %d round %d signed by this key differs from the one this journal released (%s differs)",
			storage.DecisionVote, epoch, round, part))
	}
	return nil
}

// judgedVoteConfig is the signing configuration of the epoch when a vote of this key in it is judged: the roster names this key, and the
// epoch's signing records every vote.
func (x *ConsensusManager) judgedVoteConfig(epoch uint64) (votesig.Config, bool, error) {
	own, err := x.ownKeyAt(epoch)
	if err != nil || !own {
		return votesig.Config{}, false, err
	}
	cfg, ok := x.recordsDecisions(storage.DecisionVote, epoch)
	return cfg, ok, nil
}

// noteOwnVote judges a verified vote by this root's key against the journal.
func (x *ConsensusManager) noteOwnVote(vote *abdrc.VoteMsg) error {
	if x.voting == nil || vote == nil || vote.VoteInfo == nil || vote.Author != x.id.String() {
		return nil
	}
	if done, err := x.custodyStart("live"); done {
		return err
	}
	cfg, judged, err := x.judgedVoteConfig(vote.VoteInfo.Epoch)
	if err != nil || !judged {
		return err
	}
	theirs, err := messageStatement(cfg, vote, x.id.String())
	if err != nil {
		return nil // a verified message this rule cannot read as this key's vote of its epoch's scheme says nothing about the journal
	}
	return x.judgeVote(cfg, vote.VoteInfo.Epoch, vote.VoteInfo.RoundNumber, theirs)
}

// noteOwnTimeout judges a verified timeout by this root's key against the journal.
func (x *ConsensusManager) noteOwnTimeout(tmo *abdrc.TimeoutMsg) error {
	if x.voting == nil || tmo == nil || tmo.Timeout == nil || tmo.Author != x.id.String() {
		return nil
	}
	if done, err := x.custodyStart("live"); done {
		return err
	}
	if own, err := x.ownKeyAt(tmo.Timeout.Epoch); err != nil || !own {
		return err
	}
	cfg, ok := x.recordsDecisions(storage.DecisionTimeout, tmo.Timeout.Epoch)
	if !ok {
		return nil
	}
	statement, err := tmo.Preimage(cfg)
	if err != nil {
		statement = nil
	}
	return x.judgeTimeout(tmo.Timeout.Epoch, tmo.GetRound(), statement)
}

// noteOwnQC judges the vote of this root's key that a verified certificate carries, as a vote message is judged: one for another statement
// than the journal released, or one above the epoch's mark that the journal never released, was made by another instance of the key (the
// home was restored from a copy, or the key is held twice). Votes go to one leader only, so certificates are the main view of a twin. The
// statement is the one this key's own signatures in the certificate authenticate: an entry under this node id that does not verify, in a
// legacy certificate that holds without it, is no statement of this key, and an endorsement the certificate does not carry for this key is not
// compared.
func (x *ConsensusManager) noteOwnQC(qc *drctypes.QuorumCert) error {
	if x.voting == nil || qc == nil || qc.VoteInfo == nil || !namesSigner(qc, x.id.String()) || qc.GetRound() == drctypes.GenesisRootRound {
		return nil
	}
	cfg, judged, err := x.judgedVoteConfig(qc.VoteInfo.Epoch)
	if err != nil || !judged {
		return err
	}
	theirs, err := x.attestedStatement(cfg, qc, x.id.String())
	if errors.Is(err, errNoStatementOfThisRoot) {
		return nil
	}
	if err != nil {
		return incomplete("this key's statement in the certificate of epoch %d round %d: %v", qc.VoteInfo.Epoch, qc.GetRound(), err)
	}
	return x.judgeVote(cfg, qc.VoteInfo.Epoch, qc.GetRound(), theirs)
}

// noteOwnLiveQC is noteOwnQC for a certificate a live message carries.
func (x *ConsensusManager) noteOwnLiveQC(qc *drctypes.QuorumCert) error {
	if x.voting == nil || qc == nil {
		return nil
	}
	if done, err := x.custodyStart("live"); done {
		return err
	}
	return x.noteOwnQC(qc)
}

// noteOwnTimeoutQCs judges the certificates a verified timeout carries: its own high QC, and the high QC of the previous round's timeout
// certificate.
func (x *ConsensusManager) noteOwnTimeoutQCs(t *drctypes.Timeout, last *drctypes.TimeoutCert) error {
	if t != nil {
		if err := x.noteOwnLiveQC(t.HighQc); err != nil {
			return err
		}
	}
	if last != nil && last.Timeout != nil {
		return x.noteOwnLiveQC(last.Timeout.HighQc)
	}
	return nil
}

// noteOwnState judges the vote of this root's key that each certificate of a verified recovery state carries: the committed head's own, the
// one its block carries and its commit certificate, and each pending block's. A recovery jump installs these without processing them as live
// certificates, so without this a copy of a custody home that jumps over the rounds its original signed after the copy never sees those
// votes, votes itself, and from then on judges nothing at or below its own new mark: which instance yields is left to which one the network
// stops feeding first (cp-twin, 12-14). An incomplete judgment is returned: the state is not installed, and the recovery asks again.
func (x *ConsensusManager) noteOwnState(rsp *abdrc.StateMsg) error {
	if x.voting == nil || rsp == nil {
		return nil
	}
	var qcs []*drctypes.QuorumCert
	if h := rsp.CommittedHead; h != nil {
		if h.Block != nil {
			qcs = append(qcs, h.Block.Qc)
		}
		qcs = append(qcs, h.Qc, h.CommitQc)
	}
	for _, b := range rsp.Pending {
		if b != nil {
			qcs = append(qcs, b.Qc)
		}
	}
	return x.noteOwnCarried("recovery", qcs)
}

// noteOwnCarried judges verified certificates that a recovery state or a reconstruction carried, possibly of epochs before the one installed.
// A journal that already faulted durably is not judged again (a chunk of passed-over rounds would latch it once per certificate); one whose
// fault was not recorded is, so that the evidence is recorded once it can be.
func (x *ConsensusManager) noteOwnCarried(site string, qcs []*drctypes.QuorumCert) error {
	if x.voting == nil {
		return nil
	}
	for _, qc := range qcs {
		if qc == nil || qc.VoteInfo == nil {
			continue
		}
		if done, err := x.custodyStart(site); done {
			return err
		}
		h, err := x.voting.journal.Header()
		if err != nil {
			return incomplete("the journal header: %v", err)
		}
		if h.State == signerjournal.StateFaulted {
			return nil
		}
		if err := x.noteOwnQC(qc); err != nil {
			return err
		}
	}
	return nil
}

// noteOwnProposal judges a verified proposal by this root's key against the journal's proposal reservation: a slot above it, or another block
// at it, was signed by another instance of the key.
func (x *ConsensusManager) noteOwnProposal(p *abdrc.ProposalMsg) error {
	if x.voting == nil || p == nil || p.Block == nil || p.Block.Author != x.id.String() {
		return nil
	}
	epoch, round := p.Block.Epoch, p.Block.Round
	if done, err := x.custodyStart("live"); done {
		return err
	}
	if own, err := x.ownKeyAt(epoch); err != nil || !own {
		return err
	}
	r, err := x.voting.journal.ProposalReservation()
	if err != nil {
		return incomplete("the proposal reservation: %v", err)
	}
	if !r.Covers(epoch, round) {
		return x.fault(fmt.Sprintf("a proposal at epoch %d round %d signed by this key is above the journal's reservation (epoch %d round %d)", epoch, round, r.Epoch, r.Round))
	}
	if r.Epoch == epoch && r.Round == round && r.Hash != ([32]byte{}) {
		h, err := p.Block.Hash(gocrypto.SHA256)
		if err == nil && !bytes.Equal(h, r.Hash[:]) {
			return x.fault(fmt.Sprintf("a proposal at epoch %d round %d signed by this key differs from the one the journal reserved", epoch, round))
		}
	}
	return nil
}

// custodySelfCheck judges, before the session's first signature, every statement of this key that the root's own retained, verified
// certificates and blocks carry: a home restored from a copy after the original went on signing holds certificates of its votes above the
// restored marks, and faults here instead of at the first new certificate. It does not wait for anything: on a stalled chain it judges what
// the store holds and returns. It judges as a carried certificate is judged (an epoch before the journal's admission compares only what the
// journal retained); a check that did not complete stops the root, which may not sign past evidence it has not judged.
func (x *ConsensusManager) custodySelfCheck() error {
	if x.voting == nil {
		return nil
	}
	store := x.blockStore()
	if store == nil {
		return nil
	}
	if err := x.noteOwnCarried("startup", store.RetainedQCs()); err != nil {
		return fmt.Errorf("signer custody self-check: %w", err)
	}
	root, err := store.Block(store.CommittedRound())
	if err == nil && root != nil && root.BlockData != nil {
		if err := x.noteOwnProposal(&abdrc.ProposalMsg{Block: root.BlockData}); err != nil {
			return fmt.Errorf("signer custody self-check: %w", err)
		}
	}
	return nil
}
