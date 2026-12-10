package vrschedule

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"sync"
	"time"

	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	"github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/core/epoch/rules"
	backoff "github.com/unicitynetwork/bft-core/core/epoch/rules/backoff"
	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	rulesupport "github.com/unicitynetwork/bft-core/core/epoch/rules/support"
	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	possession "github.com/unicitynetwork/bft-core/core/handoff/possession"
	handoffview "github.com/unicitynetwork/bft-core/core/handoff/view"
	vradmit "github.com/unicitynetwork/bft-core/evm/registry/admit"
	"github.com/unicitynetwork/bft-core/evm/registry/handoff"
	"github.com/unicitynetwork/bft-core/monitoring"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
	"github.com/unicitynetwork/bft-go-base/types"
)

// The root side of the staged handoff protocol (design sections 5.3.1 to 5.3.4): for the intent derived over the committed state it keeps
// the sticky possession proofs, the assembly and the successors' readiness of the committed current view and the three before it, assembles
// as its view's assembler, retains the first complete verified certificate (I-RET), and plans the Prepare. Messages for a view up to two
// ahead, or for an intent not derived here yet, are buffered per sender and re-judged when they become judgeable; nothing in the service
// ever advances a view (only committed HandoffViews do).
//
// Every signature check runs outside the service's lock: a message's own verification (Job.Verify), the re-judgment of buffered messages
// (handed back to the verification queue, or verified off the lock without one), this root's assembly and the I-RET certificate check. The
// lock guards only classification and admission, so the consensus loop's Plan and Prepared never wait on protocol work.
//
// Equivocation is bounded (design 5.3.4, review #1188 B1): per view, at most one assembly and one readiness per eligible binding are retained.
// Each signer has one conflict evidence record per view; once held, further conflicts from that signer are dropped unverified.
// Evidence lives with its view and goes with the retention window or the intent.

// Retention and buffering bounds (design 5.3.3, 5.3.4; schema constants).
const (
	RetainedViews   = 4 // the committed current view and the 3 previous ones
	BufferAhead     = 2 // views ahead of the committed current view that are buffered
	BufferPerPeer   = 64
	MaxReplacements = 1 // per sender and view (per sender and member for a proof), after a failed verification
	// PendingExpiry is how many committed root blocks a message for an intent not derived here is kept: long enough for a lagging root to
	// derive the next intent, short enough that a bogus or dead digest frees its sender's buffer.
	PendingExpiry = 64
	// DeadIntents is how many recently dead intents are remembered: their late messages are dropped outright.
	DeadIntents = 8
)

// Message is one protocol message (stages 2 to 4).
type Message struct {
	PoP       *vrhandoff.PoPOffer
	Assembly  *vrhandoff.Assembly
	Readiness *vrhandoff.Readiness
}

func (m Message) intentDigest() []byte {
	switch {
	case m.PoP != nil:
		return m.PoP.IntentDigest
	case m.Assembly != nil:
		return m.Assembly.IntentDigest
	case m.Readiness != nil:
		return m.Readiness.IntentDigest
	}
	return nil
}

func (m Message) view() (uint64, bool) {
	switch {
	case m.Assembly != nil:
		return m.Assembly.Slot, true
	case m.Readiness != nil:
		return m.Readiness.Slot, true
	}
	return 0, false
}

// formatBound is the cost bound a message is held to before anything is buffered or verified: a readiness carries at most one commitment
// per rule the support table can hold (SupportRules), which bounds its signature checks and its size (review #1188 B1, B4, B12).
func formatBound(m Message) error {
	if m.Readiness != nil && len(m.Readiness.Commitments) > rulesupport.SupportRules {
		return fmt.Errorf("vrschedule: a readiness with %d commitments (at most %d)", len(m.Readiness.Commitments), rulesupport.SupportRules)
	}
	return nil
}

// Committed is what the service learns from one committed root block: the intent derived over it (Derivable false when none is), the
// committed current view of that intent (0 until a HandoffView binds it), whether a Prepare of its attempt is committed, the incumbents
// (node id to root key), the acknowledged committee K, the committed support table and schedule.
type Committed struct {
	Derived       Derived
	Derivable     bool
	CommittedView uint64
	Prepared      bool
	PreparedBody  [32]byte
	// PreparedStage is the certificate and K evidence carried by the
	// authenticated committed Prepare companion, when available.
	PreparedStage *CertifiedStage
	Incumbents    map[string][]byte
	K             []assignment.Identity
	Table         rulesupport.SupportTable
	Schedule      []rules.Activation
	// FrozenParent and FrozenRoot are the frozen EVM parent a committed Prepare bound and its certified state root (zero otherwise): the
	// Freeze witness is fetched there in the background.
	FrozenParent, FrozenRoot [32]byte
	// Request is the committed handoff-PoP request (#1319), nil when none is held; Progress is the committed block's root canonical
	// progress (ProgressOK false when it is unknown): at or past the request's cutoff this root states the misses it saw.
	Request    *possession.PoPRequest
	Progress   uint64
	ProgressOK bool
}

// Outcome is how one offered message was judged.
type Outcome int

const (
	Retained    Outcome = iota // verified and kept
	Duplicate                  // the same message, or another valid proof of a member that already has one (sticky)
	Buffered                   // for a future view or an intent not derived here yet
	Dropped                    // stale, out of bounds, not this root's to judge, or admitted no further
	Refused                    // failed verification (format, signature, semantics): a replacement may follow
	Equivocated                // a signed conflict in one view: evidence, no replacement
)

func (o Outcome) String() string {
	return [...]string{"retained", "duplicate", "buffered", "dropped", "refused", "equivocated"}[o]
}

// Equivocation is the evidence of two conflicting signed messages of one signer in one view.
type Equivocation struct {
	Signer      string
	View        uint64
	First, Next []byte
}

// StageSet is what a root serves a restarted peer (GetStage): every retained message of the intent from a view on.
type StageSet struct {
	PoPs       []vrhandoff.PoPOffer
	Assemblies []vrhandoff.Assembly
	Readiness  []vrhandoff.Readiness
	Certified  *CertifiedStage
}

// CertifiedStage carries one assembly's verified subset and separate K support.
// Its committed view may be older than the ordinary message window.
type CertifiedStage struct {
	_           struct{} `cbor:",toarray"`
	Certificate handoffview.ViewCertificate
	KReadiness  []handoffview.Readiness
	Fresh       []rulesupport.SupportCommitment
	Witness     []byte
}

// ServiceConfig is one root's protocol participation.
type ServiceConfig struct {
	Self   string          // this root's node id
	Signer abcrypto.Signer // its root key: the assembly
	// OwnReadiness, when set, is shown every readiness that this root's own key verifiably signed and another sender delivered: a key in
	// signer custody compares it with the one readiness its journal released for the view.
	OwnReadiness func(handoffview.Readiness)
	// Send hands an outbound message (this root's assembly) to the transport, never under the service's lock; nil sends nothing.
	Send func(Message)
	// SendMiss hands this root's miss statements to the transport (#1319), never under the service's lock; nil sends nothing.
	SendMiss    func([]MissMessage)
	Log         *slog.Logger
	LeaderState *handoffview.LeaderState
	// ProjectReadiness is installed only for the authenticated quorum profile.
	ProjectReadiness func(q3format.BodyV3, q3format.ReceiptContext, []byte) (*q3format.ReadinessRoster, error)
	// VerifyPrepareWitness authenticates a retained VR proof against the committed frozen state.
	VerifyPrepareWitness         func([]byte, [32]byte, vrword.Word) error
	VerifyStandingPrepareWitness func([]byte, [32]byte, vrword.Word, []byte) error
	ReadinessGrace               time.Duration
	now                          func() time.Time
}

type readinessKey struct {
	root    string
	binding [32]byte
}

type viewState struct {
	assembly   *vrhandoff.Assembly
	assemblyAt []byte // the assembly's encoding (conflict evidence)
	body       q3format.BodyV3
	candidate  [32]byte // the held assembly's candidate digest and body identity: what its readiness names
	bodyID     [32]byte
	readiness  map[string]vrhandoff.Readiness // the certificate's one successor binding per root
	// kready holds separate incumbent-binding readiness for the K-support gate (7.3 b).
	kready    map[readinessKey]vrhandoff.Readiness
	encodings map[readinessKey][]byte
	refused   map[string]int // replacements spent by sender
	// supportWait counts readiness refused by sender only for lacking the support the gate needs: bounded like refused, and reset when the
	// support basis changes (the same readiness may then be admitted)
	supportWait map[string]int
	evidence    map[string]Equivocation // the one conflict of each equivocating signer in this view
	tried       bool                    // the complete set was checked as a certificate
}

type intentState struct {
	d             Derived
	standing      bool
	digest        [32]byte
	order         []string
	incumbents    map[string][]byte
	successors    []assignment.Identity
	byRoot        map[string]assignment.Identity
	byEVM         map[string]assignment.Identity
	supportByRoot map[string]assignment.Identity // incumbent bindings eligible for separate support-only readiness
	trustBase     []byte
	pops          map[string]vrhandoff.PoPOffer
	popRefused    map[string]int // failed proofs by sender and successor
	view          uint64
	prepared      bool
	preparedBody  [32]byte
	frozenParent  [32]byte
	frozenRoot    [32]byte
	views         map[uint64]*viewState
	iret          *PreparePlan
	supportVer    uint64
	planSupport   planSupportVerdict
	preparedStage admittedPrepareStage
	certifiedView *uint64
	grace         handoffview.ReadinessGrace
	assembled     map[uint64]bool
	basis         [32]byte // the committed schedule and support table the intent's verdicts were judged under
	basisVer      uint64   // counts the basis changes under the intent: a support verdict is of the version it was judged under
	// since is the root progress of the committed update that staged this intent here (sinceOK false when unknown): a root states misses
	// only for an intent it held from before the request's cutoff, so a root that (re)learned the intent later never states one (#1319)
	since   uint64
	sinceOK bool
	relayed map[string]bool // EVM nodes whose proof this root relayed
	// provedAll is set once this root held a fully verified assembly of the intent: its candidate carries a verified proof of every
	// successor (vrhandoff.VerifyAssembly), so no member of the roster can be missing (#1319 review P2-1)
	provedAll bool
}

type bufItem struct {
	m  Message
	at uint64 // the update it was buffered at
}

// Service is one root's protocol state (design 5.3.4).
type Service struct {
	cfg ServiceConfig
	mu  sync.Mutex
	cur *intentState
	// incumbents are the installed root committee of the last committed update, kept whether or not an intent is derivable: with K and the
	// current intent's members they are one membership version (Members)
	incumbents map[string][]byte
	k          []assignment.Identity
	// membership is set by the first update: until then no committed membership is known (Membership)
	membership bool
	tab        rulesupport.SupportTable
	sch        []rules.Activation
	// buffered messages by sender (at most BufferPerPeer each): for a future view of the current intent, or for an intent not derived
	// here yet (kept PendingExpiry updates)
	buffered map[string][]bufItem
	dead     [][32]byte
	updates  uint64
	lastSeat map[string]bool
	// requeue hands a buffered message that became judgeable back to the verification queue (set by NewQueue); false when the queue does not
	// admit it, and the message stays buffered
	requeue func(sender string, m Message) bool
	// misses are the verified miss statements by request digest (at most MissBooks), and own this root's statements of the committed request
	// it decided on (decided), re-sent every MissResendEvery updates until another request is committed (#1319)
	misses  map[[32]byte]*missBook
	decided [32]byte
	own     []MissMessage
	// request is the digest of the committed request (zero when none): only its statements are kept (#1319 review P3-3)
	request       [32]byte
	leaderRequest *possession.PoPRequest
	missRevision  uint64 // changes to the retained miss certificates
}

// MissBooks bounds the request digests whose miss statements a root keeps; MissResendEvery is how many committed updates pass between two
// sends of this root's own statements.
const (
	MissBooks       = 2
	MissResendEvery = 64
)

// MissMessage is one miss statement on the wire: the request digest, the member's staking id and the signature; the signer is the stream's
// authenticated peer.
type MissMessage struct {
	Request   [32]byte
	StakingID uint64
	Sig       []byte
}

// missBook is the statements of one request: by staking id, then signer node id.
type missBook struct {
	sigs  map[uint64]map[string][]byte
	count map[string]int // statements kept per signer (at most MaxCommittee)
	at    uint64         // the update it was last written at
}

func NewService(cfg ServiceConfig) *Service {
	return &Service{cfg: cfg, buffered: map[string][]bufItem{}, lastSeat: map[string]bool{}}
}

func (s *Service) log() *slog.Logger {
	if s.cfg.Log != nil {
		return s.cfg.Log
	}
	return slog.New(slog.DiscardHandler)
}

// followUp is the work a state change makes judgeable, done after the lock is released: buffered messages to re-judge, this root's
// assembly to make, a complete set to check as a certificate.
type followUp struct {
	pend    []queued
	asm     *assemblyTask
	cert    *certTask
	requeue func(string, Message) bool
	// out are messages this root sends as they are (a relayed proof)
	out []Message
	// misses are this root's miss statements to send
	misses []MissMessage
}

func (f *followUp) merge(g followUp) {
	f.out = append(f.out, g.out...)
	f.misses = append(f.misses, g.misses...)
	f.pend = append(f.pend, g.pend...)
	if g.asm != nil {
		f.asm = g.asm
	}
	if g.cert != nil {
		f.cert = g.cert
	}
}

func (f followUp) empty() bool { return len(f.pend) == 0 && f.asm == nil && f.cert == nil }

// Update applies one committed root block. A changed or underivable intent kills the current one (stage 0 restarts); a newly committed
// view prunes the retention window and re-judges the buffered messages. It returns the messages this root sends (its assembly).
func (s *Service) Update(c Committed) []Message {
	s.mu.Lock()
	request, missRevision := s.request, s.missRevision
	f := s.updateLocked(c)
	if s.request != ([32]byte{}) && s.request != request {
		s.leaderRequest = c.Request
	}
	if s.request != request || s.missRevision != missRevision {
		s.publishLeaderMissesLocked()
	}
	s.mu.Unlock()
	if c.Prepared && c.PreparedStage != nil {
		if err := s.admitStageCertificate(*c.PreparedStage, true); err != nil {
			s.log().Debug("VR handoff: committed Prepare certificate is not available on the current basis", "error", err)
		}
	}
	return s.finish(f)
}

// send hands this root's own messages to the transport, outside the service's lock (the transport reads the service's members).
func (s *Service) send(out []Message) {
	if s.cfg.Send == nil {
		return
	}
	for _, m := range out {
		s.cfg.Send(m)
	}
}

func (s *Service) markDead(d [32]byte) {
	s.log().Info("VR handoff: the intent died", "intent", fmt.Sprintf("%x", d[:8]), monitoring.Event(monitoring.EvVRIntentDied))
	s.dead = append(s.dead, d)
	if len(s.dead) > DeadIntents {
		s.dead = s.dead[len(s.dead)-DeadIntents:]
	}
}

func (s *Service) isDead(d []byte) bool {
	for _, x := range s.dead {
		if bytes.Equal(x[:], d) {
			return true
		}
	}
	return false
}

func (s *Service) updateLocked(c Committed) (f followUp) {
	s.updates++
	s.k, s.tab, s.sch, s.incumbents, s.membership = c.K, c.Table, c.Schedule, c.Incumbents, true
	defer s.pruneBuffered()
	defer func() { f.misses = append(f.misses, s.missesLocked(c)...) }()
	if !c.Derivable {
		if s.cur != nil {
			s.markDead(s.cur.digest)
		}
		s.cur = nil
		return followUp{}
	}
	basis := supportBasis(c.Schedule, c.Table, c.K)
	if s.cur != nil && s.cur.digest == c.Derived.Digest && s.cur.basis != basis {
		s.rebaseLocked(s.cur, basis)
	}
	if s.cur == nil || s.cur.digest != c.Derived.Digest {
		if s.cur != nil {
			s.markDead(s.cur.digest)
		}
		st, err := newIntentState(c)
		if err != nil {
			s.log().Warn("VR handoff: the derived intent cannot be staged", "error", err)
			s.cur = nil
			return followUp{}
		}
		st.basis = basis
		st.since, st.sinceOK = c.Progress, c.ProgressOK
		s.cur = st
		s.lastSeat = map[string]bool{}
		for i, d := range s.dead {
			if d == st.digest {
				s.dead = append(s.dead[:i:i], s.dead[i+1:]...)
				break
			}
		}
		s.log().Info("VR handoff: intent", "intent", fmt.Sprintf("%x", st.digest[:8]), "attempt", st.d.Intent.Attempt, "anchorRound", st.d.Intent.AnchorRound,
			"assembler0", handoffview.Assembler(st.order, 0), monitoring.Event(monitoring.EvVRIntentDerived))
	}
	st := s.cur
	st.prepared = c.Prepared
	st.preparedBody = c.PreparedBody
	st.frozenParent, st.frozenRoot = c.FrozenParent, c.FrozenRoot
	if st.iret != nil && (!st.matchesPreparedBody(st.iret.Body.Identity()) ||
		st.iret.prepared != nil && (!st.prepared || st.iret.PreparedWitnessAt(st.frozenParent, st.frozenRoot) == nil)) {
		st.iret = nil
		for _, vs := range st.views {
			vs.tried = false
		}
	}
	if c.CommittedView > st.view {
		st.view = c.CommittedView
	}
	for v := range st.views {
		if s.expiredView(st, v) {
			delete(st.views, v)
		}
	}
	return s.followLocked()
}

func (st *intentState) matchesPreparedBody(body [32]byte) bool {
	return !st.prepared || st.preparedBody == ([32]byte{}) || st.preparedBody == body
}

func (s *Service) holdsQuorumView(st *intentState, view uint64) bool {
	return st.certifiedView != nil && *st.certifiedView == view
}

func (s *Service) expiredView(st *intentState, view uint64) bool {
	return st.view >= RetainedViews && view <= st.view-RetainedViews && !s.holdsQuorumView(st, view)
}

// pruneBuffered drops buffered messages of dead intents, and those for an intent not derived here that have waited PendingExpiry updates
// (review #1188 B2: no digest, bogus or dead, holds a sender's buffer for long).
func (s *Service) pruneBuffered() {
	for sender, q := range s.buffered {
		kept := q[:0]
		for _, it := range q {
			d := it.m.intentDigest()
			current := s.cur != nil && bytes.Equal(d, s.cur.digest[:])
			if current || (!s.isDead(d) && s.updates-it.at <= PendingExpiry) {
				kept = append(kept, it)
			}
		}
		if s.buffered[sender] = kept; len(kept) == 0 {
			delete(s.buffered, sender)
		}
	}
}

// rebaseLocked carries a live intent over a change of the committed support table or schedule (astra review of #1188, P1): a RuleSupport
// control adds or replaces table entries under a live intent, which stays the same intent. Everything intent-bound stays (the sticky proofs,
// the assemblies, every retained readiness, the evidence, the replacement accounting); only the verdicts that rest on the support basis are
// judged again: the held certificate is kept unless gate (a) of 7.3 no longer holds for one of its successors under the new basis, the
// complete sets of the retained views are checked again, and readiness refused only for missing support may be sent again. Gate (b) is
// Plan's, judged on every call.
func (s *Service) rebaseLocked(st *intentState, basis [32]byte) {
	st.basis = basis
	st.basisVer++
	for _, vs := range st.views {
		vs.tried = false
		vs.supportWait = map[string]int{}
	}
	if st.iret == nil {
		return
	}
	for i, r := range st.iret.Certificate.Readiness {
		if i >= len(st.successors) {
			break
		}
		member := st.successors[i]
		if st.iret.readiness != nil {
			member = st.iret.readiness.Members[i]
		}
		if err := vradmit.VerifySuccessorSupport(s.sch, st.d.RootEpoch+1, st.d.Intent.Network, s.tab, member, r.Commitments); err != nil {
			s.log().Warn("VR handoff: the held certificate lacks support the changed basis requires; a later complete set may replace it",
				"intent", fmt.Sprintf("%x", st.digest[:8]), "error", err)
			st.iret = nil
			return
		}
	}
}

// supportBasis is the digest of the committed schedule and support table.
func supportBasis(sch []rules.Activation, tab rulesupport.SupportTable, k []assignment.Identity) [32]byte {
	b, err := types.Cbor.Marshal([]any{sch, tab.Entries, k})
	if err != nil {
		return [32]byte{0xff} // the verdicts are judged again
	}
	return sha256.Sum256(b)
}

func newIntentState(c Committed) (*intentState, error) {
	cand, err := vrhandoff.CandidateOf(c.Derived.Intent)
	if err != nil {
		return nil, err
	}
	_, tb, err := vrhandoff.TrustBase(c.Derived.Intent, c.Derived.RootEpoch)
	if err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(c.Incumbents))
	for id := range c.Incumbents {
		ids = append(ids, id)
	}
	if len(ids) == 0 {
		return nil, errors.New("no incumbents")
	}
	st := &intentState{d: c.Derived, standing: cand.Version == assignment.StandingCandidateVersion, digest: c.Derived.Digest, order: vrhandoff.AssemblerOrder(c.Derived.Digest, ids), incumbents: c.Incumbents,
		successors: cand.Identities, byRoot: map[string]assignment.Identity{}, byEVM: map[string]assignment.Identity{}, trustBase: tb,
		pops: map[string]vrhandoff.PoPOffer{}, popRefused: map[string]int{}, views: map[uint64]*viewState{}, assembled: map[uint64]bool{},
		relayed: map[string]bool{}}
	for _, m := range cand.Identities {
		st.byRoot[m.RootNodeID], st.byEVM[m.EVMNodeID] = m, m
	}
	st.supportByRoot = map[string]assignment.Identity{}
	for _, m := range c.K {
		j, successor := st.byRoot[m.RootNodeID]
		if !successor || (bytes.Equal(m.StakingID, j.StakingID) && bytes.Equal(m.RootKey, j.RootKey) && rulesupport.BindingRef(m) != rulesupport.BindingRef(j)) {
			st.supportByRoot[m.RootNodeID] = m
		}
	}
	return st, nil
}

// Offer judges one message from sender (a peer's node id, or this root's own): classification under the lock, verification off it, then
// admission. Admission (which peers may send at all) is the transport's; the verification queue (Queue) uses Prepare and Apply.
func (s *Service) Offer(sender string, m Message) (Outcome, []Message, error) {
	o, err, f := s.offer(sender, m)
	return o, s.finish(f), err
}

func (s *Service) offer(sender string, m Message) (Outcome, error, followUp) {
	j := s.Prepare(sender, m)
	if j.Verify == nil {
		return j.Outcome, j.Err, followUp{}
	}
	return s.apply(j, j.Verify())
}

// Job is one admitted message's verification, split so it runs without the service's lock (the verification service, design 5.3.4): Verify
// is pure over a snapshot of the state it was prepared against; Apply admits its result. A Job with a nil Verify is already judged.
type Job struct {
	Outcome Outcome
	Err     error
	Verify  func() error
	sender  string
	msg     Message
	st      *intentState     // the intent state it was prepared against: a revived intent of the same digest is another state
	body    *q3format.BodyV3 // an assembly's derived body
	// conflict: the job verifies a second, different message of a signer that already has one retained in the view (equivocation
	// evidence if it verifies)
	conflict    bool
	readyKey    readinessKey
	supportOnly bool
	// support: the verification judged the support a readiness carries under the basis of version basisVer
	support  bool
	basisVer uint64
}

// Prepare classifies a message under the lock: stale, buffered, duplicate, out of bounds or already equivocated is judged here; anything
// else gets its pure verification over a snapshot.
func (s *Service) Prepare(sender string, m Message) Job {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.prepareLocked(sender, m)
}

func (s *Service) prepareLocked(sender string, m Message) Job {
	d := m.intentDigest()
	st := s.cur
	j := Job{sender: sender, msg: m}
	if len(d) != 32 {
		j.Outcome, j.Err = Dropped, errors.New("vrschedule: a message without an intent")
		return j
	}
	if err := formatBound(m); err != nil {
		j.Outcome, j.Err = Dropped, err
		return j
	}
	if st == nil || !bytes.Equal(d, st.digest[:]) {
		// another intent: a dead one is dropped; one not derived here yet is buffered within the sender's own quota and expires
		if s.isDead(d) {
			j.Outcome = Dropped
			return j
		}
		j.Outcome = s.buffer(sender, m)
		return j
	}
	j.st = st
	if v, ok := m.view(); ok {
		if (v > st.view && v-st.view > BufferAhead) || s.expiredView(st, v) {
			j.Outcome = Dropped
			return j
		}
		if v > st.view {
			j.Outcome = s.buffer(sender, m)
			return j
		}
	}
	in := st.d.Intent
	switch {
	case m.PoP != nil:
		if st.standing {
			j.Outcome = Dropped
			return j
		}
		p := *m.PoP
		if _, ok := st.byEVM[p.EVMNodeID]; !ok {
			j.Outcome, j.Err = Dropped, fmt.Errorf("vrschedule: %s is not a successor validator", p.EVMNodeID)
			return j
		}
		if _, have := st.pops[p.EVMNodeID]; have {
			j.Outcome = Duplicate // sticky: the first verified proof is kept; another valid encoding is not a conflict
			return j
		}
		if st.popRefused[popKey(sender, p.EVMNodeID)] > MaxReplacements {
			j.Outcome = Dropped
			return j
		}
		j.Verify = func() error { return vrhandoff.VerifyPoP(in, p) }
	case m.Assembly != nil:
		a := *m.Assembly
		vs := st.viewOf(a.Slot)
		if vs.refused[sender] > MaxReplacements {
			j.Outcome = Dropped
			return j
		}
		incumbents := st.incumbents
		if vs.assembly != nil {
			enc, err := encodeAssembly(a)
			if err == nil && bytes.Equal(enc, vs.assemblyAt) {
				j.Outcome = Duplicate
				return j
			}
			if _, eq := vs.evidence[handoffview.Assembler(st.order, a.Slot)]; eq {
				j.Outcome = Dropped // the assembler equivocated in this view: nothing more of it is verified
				return j
			}
			// a conflict needs only its signature to be evidence
			j.conflict = true
			j.Verify = func() error { return vrhandoff.VerifyAssemblySig(a, incumbents) }
			return j
		}
		epoch, bc := st.d.RootEpoch, st.d.Body
		j.body = &q3format.BodyV3{}
		out := j.body
		j.Verify = func() error {
			if err := vrhandoff.VerifyAssemblySig(a, incumbents); err != nil {
				return err
			}
			if _, err := vrhandoff.VerifyAssembly(in, a); err != nil {
				return err
			}
			b, err := vrhandoff.DeriveBody(in, epoch, sha256.Sum256(a.Candidate), bc)
			*out = b
			return err
		}
	case m.Readiness != nil:
		r := *m.Readiness
		vs := st.viewOf(r.Slot)
		member, supportOnly, ok := s.readinessBy(st, r)
		if !ok {
			j.Outcome, j.Err = Dropped, errors.New("vrschedule: readiness of no successor or K member")
			return j
		}
		j.readyKey = readinessKey{root: member.RootNodeID, binding: rulesupport.BindingRef(member)}
		j.supportOnly = supportOnly
		enc, err := r.Encode()
		if err != nil {
			j.Outcome, j.Err = s.refuse(vs, sender, err)
			return j
		}
		prev, have := vs.encodings[j.readyKey]
		if have && bytes.Equal(prev, enc) {
			j.Outcome = Duplicate
			return j
		}
		if vs.assembly == nil {
			j.Outcome = s.buffer(sender, m) // verified once the view's assembly is held
			return j
		}
		if vs.refused[sender] > MaxReplacements || vs.supportWait[sender] > MaxReplacements {
			j.Outcome = Dropped
			return j
		}
		// a readiness for another assembly of the view is not this root's to judge (the assembler equivocated, or roots hold different
		// assemblies): dropped, and its sender keeps its seat and allowance (review #1188 B6)
		if !bytes.Equal(r.CandidateDigest, vs.candidate[:]) || !bytes.Equal(r.BodyID, vs.bodyID[:]) {
			s.noteOwnReadiness(sender, member, r)
			j.Outcome, j.Err = Dropped, errors.New("vrschedule: a readiness of another assembly of the view")
			return j
		}
		a, body, tb := *vs.assembly, vs.body, st.trustBase
		if have {
			if _, eq := vs.evidence[member.RootNodeID]; eq {
				j.Outcome = Dropped // one conflict record per member and view
				return j
			}
			j.conflict = true
			j.Verify = func() error { return vrhandoff.VerifyReadiness(in, a, body, member, tb, r) }
			return j
		}
		sch, tab, epoch := s.sch, s.tab, st.d.RootEpoch
		if supportOnly {
			// A separate incumbent binding sends readiness for rule support only (design 5.3.1 stage 4, 7.3): the same verification of its
			// envelope, receipt and commitments, the commitments' scope, and at least one commitment (there is nothing else it could support)
			j.Verify = func() error {
				if len(r.Commitments) == 0 {
					return errors.New("vrschedule: a K member's readiness without a support commitment")
				}
				if err := vrhandoff.VerifyReadiness(in, a, body, member, tb, r); err != nil {
					return err
				}
				return vradmit.CommitmentsInScope(sch, in.Network, r.Commitments)
			}
			return j
		}
		j.support, j.basisVer = true, st.basisVer
		j.Verify = func() error {
			if err := vrhandoff.VerifyReadiness(in, a, body, member, tb, r); err != nil {
				return err
			}
			s.noteOwnReadiness(sender, member, r)
			// the support it must carry for the gate to hold for it (design 5.3.3; review #1188 B7): a refusal allows a covering replacement
			return vradmit.VerifySuccessorSupport(sch, epoch+1, in.Network, tab, member, r.Commitments)
		}
	default:
		j.Outcome, j.Err = Dropped, errors.New("vrschedule: an empty message")
	}
	return j
}

// noteOwnReadiness shows OwnReadiness a readiness of another sender whose envelope this root's own key signed.
func (s *Service) noteOwnReadiness(sender string, member assignment.Identity, r vrhandoff.Readiness) {
	if s.cfg.OwnReadiness == nil || sender == s.cfg.Self || member.RootNodeID != s.cfg.Self {
		return
	}
	env, err := r.EnvelopeBytes()
	if err != nil || possession.VerifySignature(member.RootKey, r.EnvelopeSig, env) != nil {
		return
	}
	s.cfg.OwnReadiness(r)
}

func popKey(sender, evm string) string { return sender + "\x00" + evm }

// Apply admits a verified job (verr is its verification's result) against the state as it is now: a message whose intent died meanwhile is
// dropped; a verified second assembly or readiness of one signer in one view is its equivocation evidence.
func (s *Service) Apply(j Job, verr error) (Outcome, []Message, error) {
	o, err, f := s.apply(j, verr)
	return o, s.finish(f), err
}

func (s *Service) apply(j Job, verr error) (Outcome, error, followUp) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if st := s.cur; j.support && st != nil && st == j.st && j.basisVer != st.basisVer {
		// a support verdict of a basis that changed since (astra review of #1188, r2): a failure only for missing support is not charged to
		// the current basis's allowance (its sender may send it again); a pass is judged again under the current basis. A signature or format
		// failure stays the sender's.
		switch {
		case errors.Is(verr, vradmit.ErrSupportWait):
			return Dropped, verr, followUp{}
		case verr == nil:
			return Buffered, nil, followUp{pend: []queued{{sender: j.sender, msg: j.msg}}, requeue: s.requeue}
		}
	}
	o, err := s.applyLocked(j, verr)
	var f followUp
	if o == Retained {
		f = s.followLocked()
		if p := j.msg.PoP; p != nil && j.sender != s.cfg.Self && s.cur != nil && !s.cur.relayed[p.EVMNodeID] {
			// a proof a member sent to this root reaches every honest root: relayed once (#1319)
			s.cur.relayed[p.EVMNodeID] = true
			relay := *p
			f.out = append(f.out, Message{PoP: &relay})
		}
	}
	return o, err, f
}

func (s *Service) applyLocked(j Job, verr error) (Outcome, error) {
	st := s.cur
	if st == nil || st != j.st {
		return Dropped, nil
	}
	m := j.msg
	if v, ok := m.view(); ok && s.expiredView(st, v) {
		return Dropped, nil
	}
	switch {
	case m.PoP != nil:
		if verr != nil {
			st.popRefused[popKey(j.sender, m.PoP.EVMNodeID)]++
			s.lastSeat[j.sender] = true
			return Refused, verr
		}
		if _, have := st.pops[m.PoP.EVMNodeID]; have {
			return Duplicate, nil
		}
		st.pops[m.PoP.EVMNodeID] = *m.PoP
		return Retained, nil
	case m.Assembly != nil:
		a := *m.Assembly
		vs := st.viewOf(a.Slot)
		if verr != nil {
			return s.refuse(vs, j.sender, verr)
		}
		enc, err := encodeAssembly(a)
		if err != nil {
			return s.refuse(vs, j.sender, err)
		}
		if vs.assembly != nil {
			if bytes.Equal(enc, vs.assemblyAt) {
				return Duplicate, nil
			}
			return s.equivocated(vs, handoffview.Assembler(st.order, a.Slot), a.Slot, vs.assemblyAt, enc), nil
		}
		if j.conflict || j.body == nil {
			return Dropped, nil // judged as a conflict of an assembly no longer held
		}
		vs.assembly, vs.assemblyAt, vs.body = &a, enc, *j.body
		st.provedAll = true
		vs.candidate, vs.bodyID = sha256.Sum256(a.Candidate), j.body.Identity()
		return Retained, nil
	case m.Readiness != nil:
		r := *m.Readiness
		vs := st.viewOf(r.Slot)
		if !bytes.Equal(r.CandidateDigest, vs.candidate[:]) || !bytes.Equal(r.BodyID, vs.bodyID[:]) {
			return Dropped, nil // the verified job was for a view before its assembly was replaced
		}
		if verr != nil {
			return s.refuse(vs, j.sender, verr)
		}
		enc, err := r.Encode()
		if err != nil {
			return s.refuse(vs, j.sender, err)
		}
		if prev, have := vs.encodings[j.readyKey]; have {
			if bytes.Equal(prev, enc) {
				return Duplicate, nil
			}
			return s.equivocated(vs, j.readyKey.root, r.Slot, prev, enc), nil
		}
		if j.conflict {
			return Dropped, nil
		}
		vs.encodings[j.readyKey] = enc
		if j.supportOnly {
			vs.kready[j.readyKey] = r
		} else {
			vs.readiness[j.readyKey.root] = r
		}
		if s.cfg.ProjectReadiness != nil {
			vs.tried = false
		}
		st.supportVer++
		return Retained, nil
	}
	return Dropped, nil
}

// equivocated logs a signer's first verified conflict in a view as its one evidence record; later ones add nothing.
func (s *Service) equivocated(vs *viewState, signer string, view uint64, first, next []byte) Outcome {
	if _, have := vs.evidence[signer]; !have {
		vs.evidence[signer] = Equivocation{Signer: signer, View: view, First: first, Next: next}
		s.log().Warn("VR handoff: equivocation evidence", "signer", signer, "view", view)
	}
	return Equivocated
}

// buffer keeps a message for later judgment, at most BufferPerPeer per sender.
func (s *Service) buffer(sender string, m Message) Outcome {
	q := s.buffered[sender]
	if len(q) >= BufferPerPeer {
		return Dropped
	}
	s.buffered[sender] = append(q, bufItem{m: m, at: s.updates})
	return Buffered
}

func (st *intentState) viewOf(v uint64) *viewState {
	vs := st.views[v]
	if vs == nil {
		vs = &viewState{readiness: map[string]vrhandoff.Readiness{}, kready: map[readinessKey]vrhandoff.Readiness{}, encodings: map[readinessKey][]byte{}, refused: map[string]int{},
			supportWait: map[string]int{}, evidence: map[string]Equivocation{}}
		st.views[v] = vs
	}
	return vs
}

// refuse counts a failed message against its sender's replacement allowance for the view and seats the sender last for the intent; a
// readiness that only lacks the support the gate needs keeps its sender's seat (its member has not upgraded yet).
func (s *Service) refuse(vs *viewState, sender string, err error) (Outcome, error) {
	if errors.Is(err, vradmit.ErrSupportWait) {
		vs.supportWait[sender]++
		return Refused, err
	}
	vs.refused[sender]++
	s.lastSeat[sender] = true
	return Refused, err
}

// readinessBy classifies the receipt's root and binding before signature verification.
// An overlapping root's support-only message must name its incumbent binding in every commitment.
func (s *Service) readinessBy(st *intentState, r vrhandoff.Readiness) (m assignment.Identity, supportOnly, ok bool) {
	receipts, err := q3format.DecodeReceipts(r.Receipt)
	if err != nil || len(receipts) != 1 {
		return assignment.Identity{}, false, false
	}
	root := receipts[0].NodeID
	j, successor := st.byRoot[root]
	k, incumbent := st.supportByRoot[root]
	if incumbent {
		if !successor {
			return k, true, true
		}
		if len(r.Commitments) > 0 {
			for _, c := range r.Commitments {
				if !rulesupport.BindsTo(c, k) {
					return j, false, true
				}
			}
			return k, true, true
		}
	}
	return j, false, successor
}

// followLocked is the work the current state makes judgeable.
func (s *Service) followLocked() followUp {
	return followUp{pend: s.judgeableLocked(), asm: s.assembleLocked(), cert: s.completeLocked(), requeue: s.requeue}
}

// finish does a state change's follow-up work outside the lock, until none is left, and sends this root's messages it produced.
func (s *Service) finish(f followUp) []Message {
	out := f.out
	misses := f.misses
	f.out, f.misses = nil, nil
	for !f.empty() {
		switch {
		case f.cert != nil:
			s.refreshLeaderPlan()
			t := f.cert
			f.cert = nil
			s.runCertificate(t)
			if s.cfg.ProjectReadiness != nil {
				s.mu.Lock()
				f.cert = s.completeLocked()
				s.mu.Unlock()
			}
		case f.asm != nil:
			t := f.asm
			f.asm = nil
			m, more, ok := s.runAssembly(t)
			if ok {
				out = append(out, m)
			}
			f.merge(more)
		case f.requeue != nil:
			for _, p := range f.pend {
				if !f.requeue(p.sender, p.msg) {
					s.rebuffer(p.sender, p.msg) // re-judged at the next update
				}
			}
			f.pend = nil
		default:
			p := f.pend[0]
			f.pend = f.pend[1:]
			_, _, more := s.offer(p.sender, p.msg)
			f.merge(more)
		}
	}
	s.refreshLeaderPlan()
	out, misses = append(out, f.out...), append(misses, f.misses...)
	s.send(out)
	s.sendMisses(misses)
	return out
}

func (s *Service) rebuffer(sender string, m Message) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.buffer(sender, m)
}

// judgeableLocked takes out of the buffer every message the current state may now judge (its intent derived, its view committed, its
// view's assembly held, or its view stale, to be dropped), senders in their seat order. Messages still not judgeable stay buffered.
func (s *Service) judgeableLocked() []queued {
	st := s.cur
	if st == nil || len(s.buffered) == 0 {
		return nil
	}
	senders := make([]string, 0, len(s.buffered))
	for k := range s.buffered {
		senders = append(senders, k)
	}
	sort.Slice(senders, func(i, j int) bool {
		if s.lastSeat[senders[i]] != s.lastSeat[senders[j]] {
			return !s.lastSeat[senders[i]]
		}
		return senders[i] < senders[j]
	})
	var out []queued
	for _, sender := range senders {
		q := s.buffered[sender]
		kept := q[:0]
		for _, it := range q {
			if s.judgeable(st, it.m) {
				out = append(out, queued{sender: sender, msg: it.m})
			} else {
				kept = append(kept, it)
			}
		}
		if s.buffered[sender] = kept; len(kept) == 0 {
			delete(s.buffered, sender)
		}
	}
	return out
}

func (s *Service) judgeable(st *intentState, m Message) bool {
	if !bytes.Equal(m.intentDigest(), st.digest[:]) {
		return false
	}
	v, ok := m.view()
	if !ok {
		return true
	}
	if s.expiredView(st, v) {
		return true // stale: dropped when judged
	}
	if v > st.view {
		return false
	}
	if m.Readiness != nil {
		vs := st.views[v]
		return vs != nil && vs.assembly != nil
	}
	return true
}

type assemblyTask struct {
	intent vrhandoff.Intent
	view   uint64
	pops   []vrhandoff.PoPOffer
}

// assembleLocked is this root's assembly to make when it is the committed current view's assembler and every successor's proof is held.
func (s *Service) assembleLocked() *assemblyTask {
	st := s.cur
	if st == nil || st.prepared || s.cfg.Signer == nil || st.assembled[st.view] || handoffview.Assembler(st.order, st.view) != s.cfg.Self ||
		(!st.standing && len(st.pops) != len(st.successors)) {
		return nil
	}
	st.assembled[st.view] = true
	pops := make([]vrhandoff.PoPOffer, 0, len(st.pops))
	for _, p := range st.pops {
		pops = append(pops, p)
	}
	return &assemblyTask{intent: st.d.Intent, view: st.view, pops: pops}
}

// runAssembly assembles and signs outside the lock, then offers the assembly as this root's own message.
func (s *Service) runAssembly(t *assemblyTask) (Message, followUp, bool) {
	_, raw, _, err := vrhandoff.Assemble(t.intent, t.pops)
	if err != nil {
		s.log().Warn("VR handoff: cannot assemble", "view", t.view, "error", err)
		return Message{}, followUp{}, false
	}
	a, err := vrhandoff.SignAssembly(t.intent, t.view, raw, s.cfg.Signer)
	if err != nil {
		s.log().Warn("VR handoff: cannot sign the assembly", "view", t.view, "error", err)
		return Message{}, followUp{}, false
	}
	m := Message{Assembly: &a}
	o, err, f := s.offer(s.cfg.Self, m)
	if o != Retained {
		s.log().Warn("VR handoff: this root's own assembly is not retained", "outcome", o.String(), "error", err)
		return Message{}, f, false
	}
	s.log().Info("VR handoff: assembled", "intent", fmt.Sprintf("%x", a.IntentDigest[:8]), "view", t.view, monitoring.Event(monitoring.EvVRHandoffAssembled))
	return m, f, true
}

type certTask struct {
	st       *intentState
	basisVer uint64 // the basis version its support was judged under
	view     uint64
	in       vradmit.CertificateInput
	plan     PreparePlan
}

// completeLocked finds a new set of readiness envelopes for one assembly.
// An eligible certificate stays usable while a full set is being collected.
func (s *Service) completeLocked() *certTask {
	st := s.cur
	quorum := s.cfg.ProjectReadiness != nil
	if st == nil || (st.iret != nil && !quorum) {
		return nil
	}
	haveUsable := s.eligibleCertificateLocked(st)
	if haveUsable && (st.prepared || len(st.iret.Certificate.Readiness) == len(st.successors)) {
		return nil
	}
	views := make([]uint64, 0, len(st.views))
	for v := range st.views {
		views = append(views, v)
	}
	sort.Slice(views, func(i, j int) bool { return views[i] < views[j] })
	for _, view := range views {
		vs := st.views[view]
		if vs.tried || vs.assembly == nil || len(vs.readiness) == 0 || (!quorum && len(vs.readiness) != len(st.successors)) {
			continue
		}
		vs.tried = true
		if !st.matchesPreparedBody(vs.bodyID) {
			continue
		}
		rs := map[string]vrhandoff.Readiness{}
		supported := true
		for k, v := range vs.readiness {
			if err := vradmit.VerifySuccessorSupport(s.sch, st.d.RootEpoch+1, st.d.Intent.Network, s.tab, st.byRoot[k], v.Commitments); err != nil {
				supported = false
				continue
			}
			rs[k] = v
		}
		if !supported && !quorum {
			s.log().Info("VR handoff: a complete set lacks the support the gate needs; a later view may complete", "view", view)
			continue
		}
		var cert handoffview.ViewCertificate
		var err error
		if quorum {
			if len(rs) == 0 || (haveUsable && len(rs) != len(st.successors)) {
				continue
			}
			cert, err = vrhandoff.CertificateSubset(*vs.assembly, st.successors, rs, vs.body.Identity())
		} else {
			cert, err = vrhandoff.Certificate(*vs.assembly, st.successors, rs, vs.body.Identity())
		}
		if err != nil {
			continue
		}
		cand, err := rootregistry.DecodeCandidate(vs.assembly.Candidate, st.standing)
		if err != nil {
			continue
		}
		return &certTask{st: st, basisVer: st.basisVer, view: view,
			in: vradmit.CertificateInput{Certificate: cert, IntentDigest: st.digest, CommittedView: st.view, Incumbents: st.incumbents,
				CandidateBytes: vs.assembly.Candidate, Successors: st.successors, Body: vs.body, Attempt: st.d.Intent.Attempt, TrustBaseBytes: st.trustBase},
			plan: PreparePlan{Intent: st.digest, Epoch: st.d.RootEpoch, Attempt: st.d.Intent.Attempt, Predecessor: bytes.Clone(st.d.Intent.PredecessorBodyID),
				Result: vrword.Word(cand.SourceRef), Body: vs.body, Certificate: cert, ExpiresAtProgress: st.d.ExpiresAtProgress}}
	}
	return nil
}

// runCertificate verifies a set outside the lock as Freeze validity judges it.
func (s *Service) runCertificate(t *certTask) {
	verified, err := verifyReadiness(t.in, s.cfg.ProjectReadiness)
	if errors.Is(err, q3format.ErrReadinessQuorum) {
		return
	}
	if err != nil {
		s.log().Warn("VR handoff: a complete set does not verify as a certificate", "view", t.view, "error", err)
		return
	}
	s.mu.Lock()
	st := s.cur
	if !s.matchesCertificateTaskLocked(t) {
		s.mu.Unlock()
		return // a changed basis has the retained views' complete sets checked again
	}
	plan := t.plan
	plan.readiness = verified
	if st.iret == nil {
		s.retainPlanLocked(st, plan)
		s.mu.Unlock()
		return
	}
	if verified == nil {
		s.mu.Unlock()
		return
	}
	h := s.planInputLocked(st, plan)
	s.mu.Unlock()
	_, eligible := eligiblePrepare(h)
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.matchesCertificateTaskLocked(t) {
		return
	}
	if s.leaderPlanVersionLocked() != h.version || st.planSupport.version != h.version {
		st.views[t.view].tried = false
		return
	}
	if s.preferCertificateLocked(st, plan, eligible) {
		s.retainPlanLocked(st, plan)
	}
}

func (s *Service) matchesCertificateTaskLocked(t *certTask) bool {
	st := s.cur
	if st == nil || st != t.st || st.basisVer != t.basisVer || !st.matchesPreparedBody(t.plan.Body.Identity()) {
		return false
	}
	vs := st.views[t.view]
	return vs != nil && vs.assembly != nil && bytes.Equal(t.plan.Certificate.Assembly.Candidate, vs.assembly.Candidate)
}

func (s *Service) eligibleCertificateLocked(st *intentState) bool {
	return st.iret != nil && st.planSupport.version == s.leaderPlanVersionLocked() && st.planSupport.eligible
}

func (s *Service) preferCertificateLocked(st *intentState, p PreparePlan, eligible bool) bool {
	if st.iret == nil {
		return true
	}
	if !eligible {
		return false
	}
	// A stale verdict means the held certificate is still being checked.
	if st.planSupport.version != s.leaderPlanVersionLocked() {
		return false
	}
	if !st.planSupport.eligible {
		return true
	}
	return !st.prepared && len(p.Certificate.Readiness) == len(st.successors) && len(st.iret.Certificate.Readiness) < len(st.successors)
}

func (s *Service) retainPlanLocked(st *intentState, plan PreparePlan) {
	st.iret = &plan
	if plan.readiness != nil && !st.prepared {
		s.proposerReadyLocked(st, plan)
	}
	if plan.readiness != nil {
		st.certifiedView = &plan.Certificate.Assembly.Slot
	}
	s.log().Info("VR handoff: a complete verified certificate is held (I-RET)", "intent", fmt.Sprintf("%x", st.digest[:8]), "view", plan.Certificate.Assembly.Slot, monitoring.Event(monitoring.EvVRHandoffCertified))
}

type planInput struct {
	plan    PreparePlan
	sch     []rules.Activation
	tab     rulesupport.SupportTable
	k       []assignment.Identity
	kr      []handoffview.Readiness // this intent's K-member readiness (support evidence)
	st      *intentState
	version leaderPlanVersion
}

func (s *Service) held(planning bool) (planInput, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.heldLocked(planning)
}

func (s *Service) heldLocked(planning bool) (planInput, bool) {
	st := s.cur
	if st == nil || st.iret == nil || (planning && st.prepared) {
		return planInput{}, false
	}
	return s.planInputLocked(st, *st.iret), true
}

func (s *Service) planInputLocked(st *intentState, p PreparePlan) planInput {
	return planInput{plan: p, sch: s.sch, tab: s.tab, k: s.k, kr: s.kReadinessLocked(st, &p), st: st,
		version: s.leaderPlanVersionLocked()}
}

type leaderPlanVersion struct {
	intent               *intentState
	plan                 *PreparePlan
	basis, view, support uint64
	prepared             bool
}

type planSupportVerdict struct {
	version  leaderPlanVersion
	eligible bool
}

func (s *Service) leaderPlanVersionLocked() leaderPlanVersion {
	st := s.cur
	if st == nil || st.iret == nil {
		return leaderPlanVersion{}
	}
	return leaderPlanVersion{st, st.iret, st.basisVer, st.view, st.supportVer, st.prepared}
}

// refreshLeaderPlan verifies support after releasing the service lock. Only
// the same certificate, committed basis and retained support can use the result.
func (s *Service) refreshLeaderPlan() {
	s.mu.Lock()
	h, ok := s.heldLocked(false)
	if !ok {
		if s.cfg.LeaderState != nil {
			s.cfg.LeaderState.SetPlan(false, nil)
		}
		s.mu.Unlock()
		return
	}
	if h.st.planSupport.version == h.version {
		s.publishLeaderPlanLocked(h.st)
		s.mu.Unlock()
		return
	}
	s.mu.Unlock()
	_, eligible := eligiblePrepare(h)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.leaderPlanVersionLocked() != h.version {
		return
	}
	h.st.planSupport = planSupportVerdict{version: h.version, eligible: eligible}
	s.publishLeaderPlanLocked(h.st)
}

func (s *Service) publishLeaderPlanLocked(st *intentState) {
	if s.cfg.LeaderState == nil {
		return
	}
	p := *st.iret
	canPrepare := !st.prepared && s.eligibleCertificateLocked(st) && s.proposerReadyLocked(st, p)
	s.cfg.LeaderState.SetPlan(canPrepare, &handoffview.PreparedPlan{Intent: p.Intent, Result: p.Result, Body: p.Body.Identity(),
		Attempt: p.Attempt, ExpiresAtProgress: p.ExpiresAtProgress})
}

// Plan is the Prepare a leader may order (design 5.3.1 stage 5): the current intent's I-RET certificate with the rule-support evidence the
// gate (7.3) accepts over the committed table; false when no complete verified certificate is held, a Prepare is committed, or the gate
// does not hold yet. The gate is checked outside the lock.
func (s *Service) Plan() (PreparePlan, bool) {
	h, ok := s.held(true)
	if !ok {
		return PreparePlan{}, false
	}
	p, ok := eligiblePrepare(h)
	if !ok || p.readiness == nil {
		return p, ok
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.leaderPlanVersionLocked() != h.version || !s.proposerReadyLocked(h.st, p) {
		return PreparePlan{}, false
	}
	if s.cfg.LeaderState != nil {
		s.cfg.LeaderState.SetPlan(true, &handoffview.PreparedPlan{Intent: p.Intent, Result: p.Result, Body: p.Body.Identity(),
			Attempt: p.Attempt, ExpiresAtProgress: p.ExpiresAtProgress})
	}
	return p, true
}

func (s *Service) proposerReadyLocked(st *intentState, p PreparePlan) bool {
	if p.readiness == nil {
		return true
	}
	now := time.Now
	if s.cfg.now != nil {
		now = s.cfg.now
	}
	wait := s.cfg.ReadinessGrace
	if wait <= 0 {
		wait = handoffview.TestnetReadinessGrace
	}
	ctx := q3format.ContextFor(p.Body, p.Attempt, sha256.Sum256(p.Certificate.Assembly.Candidate))
	return st.grace.MayPropose(ctx, now(), wait, p.readiness.Weight)
}

func eligiblePrepare(h planInput) (PreparePlan, bool) {
	p, err := planWithSupport(h)
	return p, err == nil
}

func planWithSupport(h planInput) (PreparePlan, error) {
	p := h.plan
	p.RuleSupport = supportEvidence(h.sch, h.st.d.RootEpoch+1, h.tab, h.k)
	p.RuleSupport.KReadiness = h.kr
	if p.prepared != nil {
		p.RuleSupport.Fresh = p.prepared.fresh
	}
	st := h.st
	in := vradmit.SupportInput{Network: st.d.Intent.Network, SuccessorEpoch: st.d.RootEpoch + 1, Schedule: h.sch, Table: h.tab,
		Evidence: p.RuleSupport, Readiness: p.Certificate.Readiness, IntentDigest: st.digest[:], J: st.successors, K: h.k}
	if p.readiness != nil {
		in.Included, in.Assembly, in.BodyID = p.readiness.Members, &p.Certificate.Assembly, p.Body.Identity()
	}
	return p, vradmit.VerifyRuleSupport(in)
}

// Prepared is the retained certificate of the current intent once its attempt is prepared: the Freeze v5 it carries, with the rule-support
// evidence over the committed table.
func (s *Service) Prepared() (PreparePlan, bool) {
	h, ok := s.held(false)
	if !ok {
		return PreparePlan{}, false
	}
	if h.plan.readiness != nil {
		p, ok := eligiblePrepare(h)
		if !ok {
			return PreparePlan{}, false
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.leaderPlanVersionLocked() != h.version {
			return PreparePlan{}, false
		}
		return p, true
	}
	p := h.plan
	p.RuleSupport = supportEvidence(h.sch, h.st.d.RootEpoch+1, h.tab, h.k)
	p.RuleSupport.KReadiness = h.kr
	return p, true
}

// supportEvidence references every committed table entry of a K member's exact binding for a rule of the committed schedule. Committed
// entries were verified when they were committed: they are matched by binding (staking id, generation, root key hash), not verified again
// on the consensus loop (review #1188 r2 N3); admission resolves and checks every reference.
//
// Only a rule the gate needs K's support for is referenced: required for the successor epoch and not latched (a latched rule is already
// in force for K). That keeps the evidence within its frozen bound of 16 x 64 whatever the table holds, including support for a full
// schedule's latched genesis rule (bft-core#1398).
func supportEvidence(sch []rules.Activation, successorEpoch uint64, tab rulesupport.SupportTable, k []assignment.Identity) handoffview.RuleSupportEvidence {
	ev := handoffview.RuleSupportEvidence{}
	required := map[vrword.Word]bool{}
	for _, a := range vradmit.RequiredRules(sch, successorEpoch) {
		if a.State != rules.ActLatched {
			required[a.RuleID] = true
		}
	}
	for _, c := range tab.Entries {
		if len(c.RuleID) != 32 || !required[vrword.Word(c.RuleID)] {
			continue
		}
		for _, m := range k {
			if rulesupport.BindsTo(c, m) {
				d, err := c.Digest()
				if err == nil {
					ev.Refs = append(ev.Refs, d[:])
				}
			}
		}
	}
	sort.Slice(ev.Refs, func(i, j int) bool { return bytes.Compare(ev.Refs[i], ev.Refs[j]) < 0 })
	return ev
}

// Stage is GetStage(I, fromView): every retained message of intent from fromView on, for a restarted peer.
func (s *Service) Stage(intent [32]byte, fromView uint64) (StageSet, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.cur
	if st == nil || st.digest != intent {
		return StageSet{}, false
	}
	var out StageSet
	if st.iret != nil && st.iret.readiness != nil {
		out.Certified = &CertifiedStage{Certificate: st.iret.Certificate, KReadiness: s.kReadinessLocked(st, st.iret)}
		if p := st.iret.prepared; st.prepared && p != nil && p.parent == st.frozenParent && p.root == st.frozenRoot {
			out.Certified.Fresh, out.Certified.Witness = p.fresh, p.witness
		}
	}
	for _, p := range st.pops {
		out.PoPs = append(out.PoPs, p)
	}
	sort.Slice(out.PoPs, func(i, j int) bool { return out.PoPs[i].EVMNodeID < out.PoPs[j].EVMNodeID })
	views := make([]uint64, 0, len(st.views))
	for v := range st.views {
		if v >= fromView {
			views = append(views, v)
		}
	}
	sort.Slice(views, func(i, j int) bool { return views[i] < views[j] })
	for _, v := range views {
		vs := st.views[v]
		if vs.assembly != nil {
			out.Assemblies = append(out.Assemblies, *vs.assembly)
		}
		ids := make([]string, 0, len(vs.readiness))
		for id := range vs.readiness {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		for _, id := range ids {
			out.Readiness = append(out.Readiness, vs.readiness[id])
		}
		kids := make([]readinessKey, 0, len(vs.kready))
		for id := range vs.kready {
			kids = append(kids, id)
		}
		sort.Slice(kids, func(i, j int) bool { return kids[i].root < kids[j].root })
		for _, id := range kids {
			out.Readiness = append(out.Readiness, vs.kready[id])
		}
	}
	return out, true
}

// Evidence is the equivocation evidence of the current intent's retained views: one record per equivocating signer and view.
func (s *Service) Evidence() []Equivocation {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cur == nil {
		return nil
	}
	var out []Equivocation
	for _, vs := range s.cur.views {
		for _, e := range vs.evidence {
			out = append(out, e)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].View != out[j].View {
			return out[i].View < out[j].View
		}
		return out[i].Signer < out[j].Signer
	})
	return out
}

// Current is the current intent's digest, its committed view and whether a complete certificate is held.
func (s *Service) Current() (intent [32]byte, view uint64, complete, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cur == nil {
		return intent, 0, false, false
	}
	return s.cur.digest, s.cur.view, s.cur.iret != nil, true
}

// Members are the node ids the peer protocol admits, all of one committed update (one membership version): the installed root committee,
// K's roots and the current intent's successors' roots. The map is a fresh snapshot.
func (s *Service) Members() map[string]bool {
	m, _ := s.Membership()
	return m
}

// Membership is Members, and false until the first committed update named a membership: the caller then knows none yet (an empty map is
// not "nobody is admitted").
func (s *Service) Membership() (map[string]bool, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.membersLocked(), s.membership
}

func (s *Service) membersLocked() map[string]bool {
	out := map[string]bool{}
	for id := range s.incumbents {
		out[id] = true
	}
	for _, m := range s.k {
		out[m.RootNodeID] = true
	}
	if s.cur != nil {
		for id := range s.cur.byRoot {
			out[id] = true
		}
	}
	return out
}

func encodeAssembly(a vrhandoff.Assembly) ([]byte, error) {
	if _, err := a.SignedBytes(); err != nil {
		return nil, err
	}
	return types.Cbor.Marshal(a)
}

// kReadinessLocked is this intent's K-member readiness, the evidence of K's rule support in a Freeze v5 (design 5.1, 7.3): for each K member
// at most one verified readiness that carries a commitment, ascending by staking ID. Successor readiness can count for K when its
// commitments bind the same incumbent identity. A root can also send separate readiness for its incumbent binding.
func (s *Service) kReadinessLocked(st *intentState, plan *PreparePlan) []handoffview.Readiness {
	required := vradmit.RequiredRules(s.sch, st.d.RootEpoch+1)
	covers := func(r handoffview.Readiness) bool {
		for _, a := range required {
			found := false
			for _, c := range r.Commitments {
				if bytes.Equal(c.RuleID, a.RuleID[:]) {
					found = true
					break
				}
			}
			if !found {
				return false
			}
		}
		return true
	}
	inK := map[string]assignment.Identity{}
	for _, m := range s.k {
		inK[m.RootNodeID] = m
	}
	views := make([]uint64, 0, len(st.views))
	for v := range st.views {
		if plan.readiness != nil && v != plan.Certificate.Assembly.Slot {
			continue
		}
		views = append(views, v)
	}
	sort.Slice(views, func(i, j int) bool { return views[i] > views[j] }) // newest first
	// per K member: the newest retained readiness (a successor's or a support-only one) that is in scope and covers every rule the gate needs
	// now; failing that, the newest in scope (the plan's check then names what is missing). An older readiness never hides a newer one that
	// covers more.
	best := map[string]handoffview.Readiness{}
	bestCovers := map[string]bool{}
	consider := func(id string, r handoffview.Readiness) {
		incumbent, ok := inK[id]
		if !ok || len(r.Commitments) == 0 || vradmit.CommitmentsInScope(s.sch, st.d.Intent.Network, r.Commitments) != nil {
			return
		}
		for _, commitment := range r.Commitments {
			if !rulesupport.BindsTo(commitment, incumbent) {
				return
			}
		}
		cov := covers(r)
		if _, have := best[id]; have && (bestCovers[id] || !cov) {
			return
		}
		best[id], bestCovers[id] = r, cov
	}
	for _, v := range views {
		vs := st.views[v]
		for id, r := range vs.readiness {
			consider(id, r)
		}
		for key, r := range vs.kready {
			consider(key.root, r)
		}
	}
	// the held certificate's readiness (members shared by K and J) is a fallback once its view has aged out of the retained window: its signed
	// support must not disappear from the plan while a late K-only response is awaited
	if st.iret != nil {
		for _, r := range st.iret.Certificate.Readiness {
			if m, supportOnly, ok := s.readinessBy(st, r); ok && !supportOnly {
				consider(m.RootNodeID, r)
			}
		}
	}
	var out []handoffview.Readiness
	for _, r := range best {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool {
		return bytes.Compare(out[i].Commitments[0].StakingID, out[j].Commitments[0].StakingID) < 0
	})
	return out
}

// Presence is the readyBitmap of an expiry RejectResult of resultID (schema-v1 section 4.1, design 3.7.4): bit i set when this root holds
// a verified possession proof of the i-th successor (the intent's identities, ascending by staking id, VR's member order) for the current
// intent over resultID. It proves presence only, never absence: a clear bit is never evidence. Zero when the current intent is not of
// resultID or names more than 16 successors.
func (s *Service) Presence(resultID [32]byte) uint16 {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.cur
	if st == nil || !bytes.Equal(st.d.Intent.Source.ResultID, resultID[:]) || len(st.successors) > 16 {
		return 0
	}
	var bm uint16
	for i, m := range st.successors {
		if _, ok := st.pops[m.EVMNodeID]; ok {
			bm |= 1 << i
		}
	}
	return bm
}

// sendMisses hands this root's own miss statements to the transport, outside the service's lock.
func (s *Service) sendMisses(ms []MissMessage) {
	if s.cfg.SendMiss == nil || len(ms) == 0 {
		return
	}
	s.cfg.SendMiss(ms)
}

// missesLocked is this root's part in the certified handoff-PoP miss (#1319, astra option (a)). At the first committed update at or past the
// committed request's cutoff it decides once: if it held the request's intent continuously from no later than the request's own block, it
// signs, for every roster member whose valid proof it lacks, the statement CBOR(["UNICITY_VR_POP_MISS", 1, requestDigest, stakingID]) by its
// root key, keeps it and sends it to its peers. A root that (re)learned the intent after the request was committed (a restart, or an intent
// that was underivable for a while) states nothing: it cannot know what the members sent before. A root that held a fully verified assembly
// of the intent states nothing either: the assembly's candidate carries a verified proof of every member. Its own statements are re-sent
// every MissResendEvery updates while the request is the committed one.
func (s *Service) missesLocked(c Committed) []MissMessage {
	r := c.Request
	if r == nil {
		s.own, s.request = nil, [32]byte{}
		return nil
	}
	digest, err := r.Digest()
	if err != nil {
		s.request = [32]byte{}
		return nil
	}
	s.request = digest
	for d := range s.misses {
		if d != digest {
			delete(s.misses, d) // statements of a request that is no longer the committed one
			s.missRevision++
		}
	}
	if s.decided == digest {
		if len(s.own) > 0 && s.updates%MissResendEvery == 0 {
			return append([]MissMessage(nil), s.own...)
		}
		return nil
	}
	if !c.ProgressOK || c.Progress < r.Deadline {
		return nil
	}
	s.decided, s.own = digest, nil
	if _, incumbent := s.incumbents[s.cfg.Self]; !incumbent {
		return nil // only the predecessor committee states misses (a successor or K-only root's statements would be dropped)
	}
	st := s.cur
	// the request's own block is at root progress deadline - POP_WINDOW (control op 6)
	requestedAt := uint64(0)
	if r.Deadline >= possession.PoPWindow {
		requestedAt = r.Deadline - possession.PoPWindow
	}
	if st == nil || !bytes.Equal(st.digest[:], r.Intent) || !st.sinceOK || st.since > requestedAt || s.cfg.Signer == nil {
		s.log().Info("VR handoff: no PoP miss is stated: this root did not hold the request's intent from the request's block on",
			"request", fmt.Sprintf("%x", digest[:8]), "deadline", r.Deadline, "progress", c.Progress)
		return nil
	}
	if st.provedAll {
		s.log().Info("VR handoff: no PoP miss is stated: this root held a verified assembly, which proves every member",
			"request", fmt.Sprintf("%x", digest[:8]), "deadline", r.Deadline, "progress", c.Progress)
		return nil
	}
	if len(st.successors) != len(r.Roster) {
		return nil
	}
	var missing []uint64
	for i, m := range st.successors {
		id, ok := possession.StakingIDU64(m.StakingID)
		if !ok || id != r.Roster[i] {
			return nil
		}
		if _, have := st.pops[m.EVMNodeID]; have {
			continue
		}
		msg, err := possession.MissStatementBytes(digest, id)
		if err != nil {
			return nil
		}
		sig, err := s.cfg.Signer.SignBytes(msg)
		if err != nil {
			s.log().Warn("VR handoff: a PoP miss statement could not be signed", "error", err)
			return nil
		}
		s.own = append(s.own, MissMessage{Request: digest, StakingID: id, Sig: sig})
		s.keepMissLocked(s.cfg.Self, digest, id, sig)
		missing = append(missing, id)
	}
	s.log().Info("VR handoff: PoP misses stated at the request's cutoff", "request", fmt.Sprintf("%x", digest[:8]), "result",
		fmt.Sprintf("%x", r.ResultID[:8]), "deadline", r.Deadline, "progress", c.Progress, "missing", fmt.Sprint(missing))
	return append([]MissMessage(nil), s.own...)
}

// keepMissLocked stores one verified statement, within the bounds: MissBooks request digests (the oldest-written other than the decided one
// goes) and MaxCommittee statements per signer and digest.
func (s *Service) keepMissLocked(signer string, digest [32]byte, id uint64, sig []byte) bool {
	if s.misses == nil {
		s.misses = map[[32]byte]*missBook{}
	}
	b := s.misses[digest]
	if b == nil {
		if len(s.misses) >= MissBooks {
			var drop [32]byte
			found := false
			for d, x := range s.misses {
				if d != s.decided && (!found || x.at < s.misses[drop].at) {
					drop, found = d, true
				}
			}
			if !found {
				return false
			}
			delete(s.misses, drop)
		}
		b = &missBook{sigs: map[uint64]map[string][]byte{}, count: map[string]int{}}
		s.misses[digest] = b
	}
	b.at = s.updates
	if b.sigs[id] == nil {
		b.sigs[id] = map[string][]byte{}
	}
	if _, have := b.sigs[id][signer]; have {
		return false
	}
	if b.count[signer] >= backoff.MaxCommittee {
		return false
	}
	b.sigs[id][signer], b.count[signer] = bytes.Clone(sig), b.count[signer]+1
	s.missRevision++
	return true
}

// OfferMiss judges one miss statement a peer sent (#1319): it must name the committed request, the signer must be an incumbent of the last
// committed update, and its signature over the statement must verify by its root key (checked outside the lock). A statement of any other
// request digest is dropped, so a faulty incumbent cannot crowd the committed request's statements out.
func (s *Service) OfferMiss(signer string, m MissMessage) (Outcome, error) {
	s.mu.Lock()
	if s.request == ([32]byte{}) || m.Request != s.request {
		s.mu.Unlock()
		return Dropped, errors.New("vrschedule: a PoP miss statement of another request than the committed one")
	}
	key, ok := s.incumbents[signer]
	if b := s.misses[m.Request]; ok && b != nil && b.sigs[m.StakingID] != nil {
		if _, have := b.sigs[m.StakingID][signer]; have {
			s.mu.Unlock()
			return Duplicate, nil
		}
	}
	s.mu.Unlock()
	if !ok {
		return Dropped, fmt.Errorf("vrschedule: a PoP miss statement by %s, who is no incumbent", signer)
	}
	if len(m.Sig) != 65 {
		return Refused, errors.New("vrschedule: a PoP miss statement's signature is not 65 bytes")
	}
	msg, err := possession.MissStatementBytes(m.Request, m.StakingID)
	if err != nil {
		return Refused, err
	}
	if err := possession.VerifySignature(key, m.Sig, msg); err != nil {
		return Refused, fmt.Errorf("vrschedule: a PoP miss statement by %s does not verify: %w", signer, err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if k, still := s.incumbents[signer]; !still || !bytes.Equal(k, key) {
		return Dropped, nil
	}
	if !s.keepMissLocked(signer, m.Request, m.StakingID, m.Sig) {
		return Dropped, nil
	}
	s.publishLeaderMissesLocked()
	return Retained, nil
}

// MissCertificates are the miss statements this root holds for a request, as one certificate per roster member that has any (signatures
// ascending by node id), in roster order. Whether a certificate reaches the quorum is the caller's to judge against the committee.
func (s *Service) MissCertificates(r possession.PoPRequest) []possession.MissCertificate {
	digest, err := r.Digest()
	if err != nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.missCertificatesLocked(r.Roster, digest)
}

func (s *Service) publishLeaderMissesLocked() {
	if s.cfg.LeaderState == nil || s.leaderRequest == nil {
		return
	}
	if digest, err := s.leaderRequest.Digest(); err == nil {
		s.cfg.LeaderState.SetMisses(digest, s.missCertificatesLocked(s.leaderRequest.Roster, digest))
	}
}

func (s *Service) missCertificatesLocked(roster []uint64, digest [32]byte) []possession.MissCertificate {
	b := s.misses[digest]
	if b == nil {
		return nil
	}
	var out []possession.MissCertificate
	for _, id := range roster {
		sigs := b.sigs[id]
		if len(sigs) == 0 {
			continue
		}
		ids := make([]string, 0, len(sigs))
		for n := range sigs {
			ids = append(ids, n)
		}
		sort.Strings(ids)
		c := possession.MissCertificate{StakingID: id}
		for _, n := range ids {
			c.Sigs = append(c.Sigs, possession.MissSig{NodeID: n, Sig: bytes.Clone(sigs[n])})
		}
		out = append(out, c)
	}
	return out
}
