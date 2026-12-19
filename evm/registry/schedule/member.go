package vrschedule

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"time"

	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	"github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/core/epoch/rules"
	"github.com/unicitynetwork/bft-core/core/epoch/rules/fence"
	rulesupport "github.com/unicitynetwork/bft-core/core/epoch/rules/support"
	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	possession "github.com/unicitynetwork/bft-core/core/handoff/possession"
	handoffview "github.com/unicitynetwork/bft-core/core/handoff/view"
	"github.com/unicitynetwork/bft-core/evm/registry/admit"
	"github.com/unicitynetwork/bft-core/evm/registry/handoff"
	"github.com/unicitynetwork/bft-core/monitoring"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
	"github.com/unicitynetwork/bft-go-base/types"
)

// The node side of the handoff protocol (VT-09, ristik/bft-core#1149; design sections 5.3.2, 5.3.3). A node that is a successor member of the
// derived intent (admitted or elected) does every member step itself, from the state its own service holds over the committed chain: its
// sticky possession proof (stage 2, one per intent and member, persisted and re-served), its readiness over a fully verified assembly of the
// committed current view (stage 4) with the support commitments of every rule the gate needs, and the staging of the candidate for the
// pre-connection to the successor committee and the in-process switch. No host-side drive and no harness plays the member.
//
// Member rules (5.3.3): readiness is signed only for an assembly the service verified in full (signature of the view's assembler, the
// candidate's semantics and every possession proof, the derived body) in the committed current view; (intent, view, candidate digest) is
// persisted durably before readiness is released. Both bindings of a recovering member sign the same assembly, once per binding.
// A restarted member resumes at the service's committed view and re-sends the signatures it persisted. Nothing here advances a view.
//
// The member file (vr-member.json in the node's home) is a safety store like the root's safety store and the key store: it must be
// preserved across restarts, upgrades and backups. A node that loses it can sign a second assembly in a view it already signed, which is
// equivocation. A missing file is an empty state and is never an error, so deleting it is silent.
//
// Rule support (7.3): a member commits only to rules whose (ruleId, releaseDigest) this binary implements (ImplementedRules, empty for PoA
// today, or MemberConfig.Supports). It signs no readiness for a view while a rule the gate requires is not implemented here: it logs
// UpgradeRequired and waits, rather than counting as a supporter of a release it does not run.

// ImplementedRules are the rules (ruleId, releaseDigest) this binary implements, which its members may support (design 7.3, 7.4). It is empty
// today (the PoA generation has no activation rule); a release that implements a rule adds its pair here.
var ImplementedRules = map[[2]vrword.Word]bool{}

// SupportsRule reports the binary's default support for a scheduled rule. The
// release digest is advisory for a rule in the binary's compiled-in set.
func SupportsRule(ruleID, releaseDigest vrword.Word) bool {
	return vrrules.Known().Has(ruleID) || ImplementedRules[[2]vrword.Word{ruleID, releaseDigest}]
}

// ErrMember reports a member step this node refuses.
var ErrMember = errors.New("vrschedule: member")

// ResendEvery is how often a member re-sends its possession proof until the view's assembly is held, and its readiness until the
// intent's certificate is complete (a peer that was not reachable or that restarted learns it; peers also pull it with GetStage).
const ResendEvery = 5 * time.Second

// Staged is what the member hands to the staging hook once it holds a verified assembly: the successor body, its candidate digest, the
// attempt and the candidate's identities (the successor's EVM validators and roots).
type Staged struct {
	Intent          [32]byte // the intent the candidate belongs to: a staging write is made only while it is the active one
	Body            q3format.BodyV3
	CandidateDigest [32]byte
	Attempt         uint64
	Identities      []assignment.Identity
}

// ReadinessCustody issues the readiness and support commitments of a member whose root key is in signer custody (a checkpoint-started
// root): each operation constructs and records its own statement under the custody's readiness admission, at most one candidate per
// (intent, view). The member then stages the exact candidate before it asks for a readiness, and re-offers a saved one only while the
// admission holds.
type ReadinessCustody interface {
	PublicKey() []byte
	Admitted() error
	Readiness(a vrhandoff.Assembly, attempt uint64, body q3format.BodyV3, trustBase []byte, commitments []vrhandoff.SupportCommitment, support bool) (vrhandoff.Readiness, error)
	Commitment(network uint64, c vrhandoff.SupportCommitment) (vrhandoff.SupportCommitment, error)
}

// MemberConfig is one node's member participation.
type MemberConfig struct {
	Self       string          // this node's root node id
	RootSigner abcrypto.Signer // its root key: the readiness and the support commitments; nil with Custody
	// Custody, when set, issues the readiness and support commitments instead of RootSigner (a root key in signer custody).
	Custody   ReadinessCustody
	EVMSigner abcrypto.Signer // its EVM key: the possession proof; nil: the node holds no EVM key and sends none
	// EVMPoP is the typed possession-proof provider (VT-09, #1201): the local one (LocalPoP, the EVM key in this process) or the authority
	// one (AuthorityPoP: the key stays in its signing authority). It takes precedence over EVMSigner, which is shorthand for LocalPoP.
	EVMPoP PoPProvider
	// Path is the member's persisted state (sticky proofs, signed views); empty keeps it in memory only (tests).
	Path           string
	BoundaryWrites *DeferredBoundaryWrites
	// Send hands an outbound message to the transport; nil sends nothing.
	Send func(Message)
	// Supports reports whether this node implements an effective rule's release and supports it; nil: the compiled-in ImplementedRules
	// (a node supports nothing it does not run).
	Supports func(rules.Activation) bool
	// EVMNodeID is the node id of the EVM key (EVMSigner): the member refuses to sign a possession proof when it is not the EVM node id the
	// intent names for this node (a wrong --vr-evm-keys).
	EVMNodeID string
	// Stage stages a verified candidate for the pre-connection and the in-process switch; its error is logged, never fatal.
	Stage func(Staged) error
	// ShardDuty, asked with the EVM node ID the intent names before every possession proof and readiness of a successor member (a saved one
	// that is re-offered included), says why the paired shard node cannot vote, or that nothing shows that it can; the member then gives
	// neither. A full shard node that is only down is no reason: the certified miss at the cutoff would cost an honest incumbent its next seat.
	// The successor's weight counts from the activation on, so a node whose shard node only follows must not declare itself. Withholding the
	// proof, and not only the readiness, lets the result expire with a certified miss, so the next election does without this member. It is not
	// asked for an incumbent's separate support of a rule, which adds no weight. Nil asks nobody (tests); root-node run always sets it.
	ShardDuty func(evmNodeID string) error
	// Hold, when set and true, makes the member hold back its readiness (the possession proof goes out): a development test hook that lets a
	// lane restart a member between its proof and its readiness. Production nodes leave it nil.
	Hold func() bool
	Log  *slog.Logger
	Now  func() time.Time
}

// memberFile is the persisted member state.
type memberFile struct {
	Version int            `json:"version"`
	Intents []memberIntent `json:"intents"`
}

const (
	memberFileVersionSingleBinding = 1
	memberFileVersion              = 2
)

type memberIntent struct {
	Intent  string       `json:"intent"`
	Epoch   uint64       `json:"rootEpoch"`
	Attempt uint64       `json:"attempt"`
	PoP     string       `json:"pop,omitempty"`
	Views   []memberView `json:"views,omitempty"`
}

type memberView struct {
	View             uint64 `json:"view"`
	CandidateDigest  string `json:"candidateDigest"`
	Readiness        string `json:"readiness,omitempty"`
	SupportReadiness string `json:"supportReadiness,omitempty"`
}

// Member is the node-side protocol participant over a Service.
type Member struct {
	cfg MemberConfig
	svc *Service

	mu            sync.Mutex
	file          memberFile
	lastPoP       time.Time
	lastRd        time.Time
	lastSupportRd time.Time
	staged        [32]byte
	noEVMKey      bool
	warned        map[uint64]bool
	upgrade       map[vrword.Word]bool
}

// NewMember loads the persisted state (a missing file is an empty state; a corrupt one is an error: a member must not forget a signed view).
func NewMember(svc *Service, cfg MemberConfig) (*Member, error) {
	if cfg.Self == "" || (cfg.RootSigner == nil) == (cfg.Custody == nil) {
		return nil, fmt.Errorf("%w: a node id and exactly one of a root key and signer custody are required", ErrMember)
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.EVMPoP == nil && cfg.EVMSigner != nil {
		cfg.EVMPoP = LocalPoP{Signer: cfg.EVMSigner}
	}
	m := &Member{cfg: cfg, svc: svc}
	if cfg.Path != "" {
		raw, err := os.ReadFile(cfg.Path) // #nosec G304 -- the node's own state file
		switch {
		case errors.Is(err, os.ErrNotExist):
		case err != nil:
			return nil, err
		default:
			if err := json.Unmarshal(raw, &m.file); err != nil {
				return nil, fmt.Errorf("%w: %s: %w", ErrMember, cfg.Path, err)
			}
			if err := m.validateFile(); err != nil {
				return nil, fmt.Errorf("%w: %s: %w", ErrMember, cfg.Path, err)
			}
		}
	}
	return m, nil
}

// rootKey is this node's root public key.
func (m *Member) rootKey() ([]byte, error) {
	if m.cfg.Custody != nil {
		return m.cfg.Custody.PublicKey(), nil
	}
	ver, err := m.cfg.RootSigner.Verifier()
	if err != nil {
		return nil, err
	}
	return ver.MarshalPublicKey()
}

// validateFile checks the persisted anti-equivocation record in full before the member may sign anything (a node whose record is inconsistent
// refuses to start: it must not resume signing over a record it cannot trust, and a bad record is never silently dropped): the format
// version; canonical, unique intent ids; unique views; every saved readiness decodes canonically, names this node's receipt, agrees with the
// (intent, view, candidate digest) it is indexed under and carries a valid envelope signature of this node's own root key; every saved proof
// decodes and names its intent. (What needs the committed context, a proof's validity against the intent, is checked when the intent is
// current: an invalid proof is derived again then, never a readiness.)
func (m *Member) validateFile() error {
	if m.file.Version != memberFileVersionSingleBinding && m.file.Version != memberFileVersion {
		return fmt.Errorf("member file version %d, want %d or %d", m.file.Version, memberFileVersionSingleBinding, memberFileVersion)
	}
	key, err := m.rootKey()
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	for i, mi := range m.file.Intents {
		d, err := hex.DecodeString(mi.Intent)
		if err != nil || len(d) != 32 || hex.EncodeToString(d) != mi.Intent {
			return fmt.Errorf("intent %d: not a canonical 32-byte hex digest", i)
		}
		if seen[mi.Intent] {
			return fmt.Errorf("intent %x appears twice", d[:8])
		}
		seen[mi.Intent] = true
		if mi.PoP != "" {
			raw, err := hex.DecodeString(mi.PoP)
			var p vrhandoff.PoPOffer
			if err == nil {
				err = types.Cbor.Unmarshal(raw, &p)
			}
			if err != nil {
				return fmt.Errorf("intent %x: the saved possession proof does not decode: %w", d[:8], err)
			}
			if !bytes.Equal(p.IntentDigest, d) {
				return fmt.Errorf("intent %x: the saved possession proof is of another intent", d[:8])
			}
		}
		views := map[uint64]bool{}
		for _, v := range mi.Views {
			if views[v.View] {
				return fmt.Errorf("intent %x: view %d is recorded twice", d[:8], v.View)
			}
			views[v.View] = true
			cd, err := hex.DecodeString(v.CandidateDigest)
			if err != nil || len(cd) != 32 {
				return fmt.Errorf("intent %x view %d: the candidate digest is not 32 bytes of hex", d[:8], v.View)
			}
			if err := m.validateSavedReadiness(v.Readiness, d, cd, v.View, key); err != nil {
				return fmt.Errorf("intent %x view %d: %w", d[:8], v.View, err)
			}
			if v.SupportReadiness != "" {
				if m.file.Version == memberFileVersionSingleBinding {
					return fmt.Errorf("intent %x view %d: separate support readiness requires member file version %d", d[:8], v.View, memberFileVersion)
				}
				if err := m.validateSavedReadiness(v.SupportReadiness, d, cd, v.View, key); err != nil {
					return fmt.Errorf("intent %x view %d support readiness: %w", d[:8], v.View, err)
				}
			}
		}
	}
	return nil
}

func (m *Member) validateSavedReadiness(encoded string, intent, candidate []byte, view uint64, key []byte) error {
	raw, err := hex.DecodeString(encoded)
	if err != nil || len(raw) == 0 {
		return errors.New("the saved readiness is not hex")
	}
	r, err := handoffview.DecodeReadiness(raw)
	if err != nil {
		return fmt.Errorf("the saved readiness does not decode: %w", err)
	}
	if !bytes.Equal(r.IntentDigest, intent) || r.Slot != view || !bytes.Equal(r.CandidateDigest, candidate) {
		return errors.New("the saved readiness is of another intent, view or candidate than its record")
	}
	if rs, err := handoffview.RuleSupportDigest(r.Commitments); err != nil || !bytes.Equal(rs[:], r.RuleSupportDigest) {
		return errors.New("the saved readiness' rule-support digest is not its commitments'")
	}
	receipt, err := handoffview.ReadinessReceipt(r.Receipt, m.cfg.Self)
	if err != nil || len(receipt.Signature) == 0 {
		return fmt.Errorf("the saved readiness is not this node's receipt: %v", err)
	}
	env, err := r.EnvelopeBytes()
	if err != nil {
		return err
	}
	if err := possession.VerifySignature(key, r.EnvelopeSig, env); err != nil {
		return fmt.Errorf("the saved readiness is not signed by this node's root key: %w", err)
	}
	return nil
}

func (m *Member) log() *slog.Logger {
	if m.cfg.Log != nil {
		return m.cfg.Log
	}
	return slog.New(slog.DiscardHandler)
}

func (m *Member) persist() error {
	if m.cfg.Path == "" {
		return nil
	}
	if m.file.Version == 0 {
		m.file.Version = memberFileVersionSingleBinding
	}
	raw, err := json.Marshal(m.file)
	if err != nil {
		return err
	}
	return m.cfg.BoundaryWrites.Replace(m.cfg.Path, raw)
}

// memberMaxIntents bounds the file: intents of the current or a later (root epoch, attempt) are never evicted (a revived intent's signed
// views must survive); only strictly older ones go, and when the bound is still reached no further intent is recorded and the member signs
// nothing new (it never evicts a record that may matter).
const memberMaxIntents = 16

func (m *Member) intent(d [32]byte, epoch, attempt uint64) *memberIntent {
	h := hex.EncodeToString(d[:])
	for i := range m.file.Intents {
		if m.file.Intents[i].Intent == h {
			return &m.file.Intents[i]
		}
	}
	kept := m.file.Intents[:0]
	for _, x := range m.file.Intents {
		if x.Epoch < epoch || (x.Epoch == epoch && x.Attempt < attempt) {
			continue // strictly older than the intent in hand
		}
		kept = append(kept, x)
	}
	m.file.Intents = kept
	if len(m.file.Intents) >= memberMaxIntents {
		return nil // the record is full of intents that may still revive: no new signing until an operator has dealt with the file
	}
	m.file.Intents = append(m.file.Intents, memberIntent{Intent: h, Epoch: epoch, Attempt: attempt})
	return &m.file.Intents[len(m.file.Intents)-1]
}

func (mi *memberIntent) view(v uint64) *memberView {
	for i := range mi.Views {
		if mi.Views[i].View == v {
			return &mi.Views[i]
		}
	}
	return nil
}

// memberState is what a successor member reads of its service: the derived intent, whether this node is one of its successors, what the
// service holds of its messages, and the committed current view's verified assembly.
type memberState struct {
	standing    bool
	intent      vrhandoff.Intent
	digest      [32]byte
	rootEpoch   uint64
	self        assignment.Identity
	successor   bool
	supportOnly bool
	incumbent   *assignment.Identity // separate support binding for a root that is also a successor
	popHeld     bool
	view        uint64
	prepared    bool
	complete    bool
	assembly    *vrhandoff.Assembly
	body        q3format.BodyV3
	candidate   [32]byte
	trustBase   []byte
	// the assembly and body of the retained certificate once a Prepare is committed (the staging of a node that learns of it only then)
	prepAssembly *vrhandoff.Assembly
	prepBody     q3format.BodyV3
	schedule     []rules.Activation
	table        rulesupport.SupportTable
	successors   []assignment.Identity
	// tok names the committed state this snapshot was taken over: a decision to sign or send is released only while it still holds
	tok stateToken
}

func (s *Service) memberState(self string) (memberState, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.cur
	if st == nil {
		return memberState{}, false
	}
	ms := memberState{standing: st.standing, intent: st.d.Intent, digest: st.digest, rootEpoch: st.d.RootEpoch, view: st.view, prepared: st.prepared, complete: st.iret != nil,
		trustBase: st.trustBase, schedule: s.sch, table: s.tab, successors: st.successors, tok: s.tokenLocked()}
	ms.self, ms.successor = st.byRoot[self]
	if k, ok := st.supportByRoot[self]; ok {
		if ms.successor {
			ms.incumbent = &k
		} else {
			ms.self, ms.supportOnly = k, true
		}
	}
	if !ms.successor && !ms.supportOnly {
		return ms, true
	}
	_, ms.popHeld = st.pops[ms.self.EVMNodeID]
	if ms.successor && st.prepared && st.iret != nil {
		a := st.iret.Certificate.Assembly
		ms.prepAssembly, ms.prepBody = &a, st.iret.Body
	}
	if vs := st.views[st.view]; vs != nil && vs.assembly != nil {
		a := *vs.assembly
		ms.assembly, ms.body, ms.candidate = &a, vs.body, vs.candidate
	}
	return ms, true
}

// stateToken names the committed state a member's decision was made over: the intent's state, its committed view and its support basis. A
// decision to sign or to send is released only while the service is still in exactly that state and no Prepare is committed.
type stateToken struct {
	st       *intentState
	view     uint64
	basisVer uint64
	body     [32]byte
}

func (s *Service) tokenLocked() stateToken {
	t := stateToken{st: s.cur, view: s.cur.view, basisVer: s.cur.basisVer}
	if vs := s.cur.views[t.view]; s.cfg.ProjectReadiness != nil && vs != nil {
		t.body = vs.bodyID
	}
	return t
}

func (s *Service) tokenValidLocked(t stateToken) bool {
	return t.st != nil && s.cur == t.st && !t.st.prepared && s.tokenLocked() == t
}

func (s *Service) tokenValid(t stateToken) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.tokenValidLocked(t)
}

var errStaleState = errors.New("vrschedule: the committed state moved on")

// releaseOwn admits this node's own message into the service and reports whether it may be sent, atomically with the committed state it was
// decided over: under the service's lock it re-checks the token (the intent, its committed view, no Prepare, the support basis) and admits the
// message without verifying it again (the member verified what it signed). Only a retained or an already held message may be sent; a
// dropped, buffered or refused one never is. The follow-up work (this node's own assembly) runs after the lock is released. The transport
// send itself stays outside the lock (the transport reads the service's members): a commit that lands between this check and the send leaves a
// message in flight, as any sent message may be.
func (s *Service) releaseOwn(t stateToken, self string, m Message) (Outcome, error) {
	s.mu.Lock()
	if !s.tokenValidLocked(t) {
		s.mu.Unlock()
		return Dropped, errStaleState
	}
	j := s.prepareLocked(self, m)
	o, err := j.Outcome, j.Err
	var f followUp
	if j.Verify != nil {
		o, err = s.applyLocked(j, nil)
		if o == Retained {
			f = s.followLocked()
		}
	}
	s.mu.Unlock()
	s.finish(f)
	return o, err
}

// sendable is whether an outcome of releaseOwn lets the message go out.
func sendable(o Outcome) bool { return o == Retained || o == Duplicate }

// Step does whatever the member owes in the state its service holds now; it is idempotent and cheap, called after every committed update,
// every retained message and on a timer. It returns the first error of its steps (logged by the caller; a later Step retries).
func (m *Member) Step() error {
	st, ok := m.svc.memberState(m.cfg.Self)
	if !ok || !(st.successor || st.supportOnly) {
		return nil
	}
	if st.successor && !st.prepared && m.cfg.ShardDuty != nil {
		// asked outside the lock; what follows is released only over the state st was taken from
		if err := m.cfg.ShardDuty(st.self.EVMNodeID); err != nil {
			return fmt.Errorf("%w: no possession proof and no readiness are given: %w", ErrMember, err)
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if st.prepared {
		// a Prepare is committed: nothing is signed any more, but a successor that learns the certificate's assembly only now (it restarted, or
		// joined late) still stages it, for the pre-connection and the in-process switch
		if st.successor && st.prepAssembly != nil {
			cd := sha256.Sum256(st.prepAssembly.Candidate)
			if err := m.stage(st, st.prepBody, cd); err != nil {
				m.log().Warn("VR handoff member: staging the prepared candidate failed", "error", err)
			}
		}
		return nil
	}
	var errs []error
	if st.successor && !st.standing {
		if err := m.stepPoP(st); err != nil {
			errs = append(errs, err)
		}
	}
	if st.assembly != nil && (m.cfg.Hold == nil || !m.cfg.Hold()) {
		if err := m.stepReadiness(st, false, &m.lastRd); err != nil {
			errs = append(errs, err)
		}
		if st.incumbent != nil {
			st.self, st.successor, st.supportOnly = *st.incumbent, false, true
			if err := m.stepReadiness(st, true, &m.lastSupportRd); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

func (m *Member) send(msg Message) {
	if m.cfg.Send != nil {
		m.cfg.Send(msg)
	}
}

// stepPoP: stage 2. One proof per (intent, member), signed once, verified, persisted, kept in the service and re-sent until the view's
// assembly is held. A restarted member re-offers its persisted proof to its fresh service. A proof is never persisted before it verifies, and
// a persisted one that does not verify (an older wrong key) is derived again: only the proof is replaced, never a signed view.
func (m *Member) stepPoP(st memberState) error {
	mi := m.intent(st.digest, st.rootEpoch, st.intent.Attempt)
	if mi == nil {
		return fmt.Errorf("%w: the member file holds the bound of intents that may still revive: nothing new is recorded or signed", ErrMember)
	}
	var p vrhandoff.PoPOffer
	have := false
	if mi.PoP != "" {
		raw, err := hex.DecodeString(mi.PoP)
		if err == nil {
			err = types.Cbor.Unmarshal(raw, &p)
		}
		if err == nil {
			err = vrhandoff.VerifyPoP(st.intent, p)
		}
		if err == nil && p.EVMNodeID != st.self.EVMNodeID {
			err = fmt.Errorf("the saved proof is of EVM node %s, not this member's %s", p.EVMNodeID, st.self.EVMNodeID)
		}
		if err != nil {
			m.log().Warn("VR handoff member: the persisted possession proof does not verify; it is derived again", "error", err)
			mi.PoP = ""
		} else {
			have = true
		}
	}
	if !have {
		if m.cfg.EVMPoP == nil {
			if !m.noEVMKey {
				m.noEVMKey = true
				m.log().Warn("VR handoff member: this node holds no EVM key, so it cannot send its possession proof", "intent", fmt.Sprintf("%x", st.digest[:8]))
			}
			return nil
		}
		if m.cfg.EVMNodeID != "" && m.cfg.EVMNodeID != st.self.EVMNodeID {
			return fmt.Errorf("%w: the EVM key given (--vr-evm-keys) is node %s, the intent names %s as this node's EVM node", ErrMember, m.cfg.EVMNodeID, st.self.EVMNodeID)
		}
		var err error
		if p, err = m.offerPoP(st); err != nil {
			return fmt.Errorf("%w: possession proof: %w", ErrMember, err)
		}
		if err := vrhandoff.VerifyPoP(st.intent, p); err != nil {
			return fmt.Errorf("%w: the possession proof of the EVM key given does not verify against the intent: %w", ErrMember, err)
		}
		raw, err := types.Cbor.Marshal(p)
		if err != nil {
			return err
		}
		mi.PoP = hex.EncodeToString(raw)
		if err := m.persist(); err != nil { // persisted before it is released
			mi.PoP = ""
			return fmt.Errorf("%w: persisting the possession proof: %w", ErrMember, err)
		}
		m.log().Info("VR handoff member: possession proof", "intent", fmt.Sprintf("%x", st.digest[:8]), "evm", st.self.EVMNodeID, monitoring.Event(monitoring.EvVRMemberPossession))
	}
	// released only over the committed state this step started from, and sent only if the service admitted it (or already holds it)
	o, err := m.svc.releaseOwn(st.tok, m.cfg.Self, Message{PoP: &p})
	if errors.Is(err, errStaleState) {
		return nil // the committed state moved on: the next step starts from the new one (the proof is persisted, sticky)
	}
	if !sendable(o) {
		return fmt.Errorf("%w: this node's own possession proof is not admitted (%s): %v", ErrMember, o, err)
	}
	if st.assembly == nil && m.cfg.Now().Sub(m.lastPoP) >= ResendEvery {
		m.lastPoP = m.cfg.Now()
		m.send(Message{PoP: &p})
	}
	return nil
}

// supports reports whether this node implements and supports a rule's release: its own Supports, else the compiled-in ImplementedRules.
func (m *Member) supports(a rules.Activation) bool {
	if m.cfg.Supports != nil {
		return m.cfg.Supports(a)
	}
	// rule support decides; the release digest is advisory (design section 7.4): a rule of this binary's compiled-in set (vrrules) is supported
	// whatever release digest the schedule names
	return SupportsRule(a.RuleID, a.ReleaseDigest)
}

// commitments are the support commitments of every effective or latched rule the gate needs for a successor of this root epoch (strictly
// ascending by rule id), by this node's root key. A rule this node does not support is reported in missing: a successor signs no readiness
// while one is missing (it would burn its one signature of the view on a readiness the gate refuses, and claim a release it does not run).
func (m *Member) commitments(st memberState) (cs []vrhandoff.SupportCommitment, missing []rules.Activation, err error) {
	for _, a := range vradmit.RequiredRules(st.schedule, st.rootEpoch+1) {
		if !m.supports(a) {
			missing = append(missing, a)
			continue
		}
		var c vrhandoff.SupportCommitment
		var err error
		if m.cfg.Custody != nil {
			c, err = m.cfg.Custody.Commitment(st.intent.Network, vrhandoff.UnsignedCommitment(st.intent.Network, st.self, a.RuleID, a.ReleaseDigest))
		} else {
			c, err = vrhandoff.SignCommitment(st.intent.Network, st.self, a.RuleID, a.ReleaseDigest, m.cfg.RootSigner)
		}
		if err != nil {
			return nil, nil, err
		}
		cs = append(cs, c)
	}
	return cs, missing, nil
}

// stepReadiness: stage 4, over the verified assembly of the committed current view.
func (m *Member) stepReadiness(st memberState, separate bool, lastSent *time.Time) error {
	mi := m.intent(st.digest, st.rootEpoch, st.intent.Attempt)
	if mi == nil {
		return fmt.Errorf("%w: the member file holds the bound of intents that may still revive: nothing new is recorded or signed", ErrMember)
	}
	cd := sha256.Sum256(st.assembly.Candidate)
	pv := mi.view(st.view)
	if separate && (pv == nil || pv.Readiness == "") {
		return nil // The successor signs first, fixing the assembly for both bindings.
	}
	var saved string
	if pv != nil {
		if pv.CandidateDigest != hex.EncodeToString(cd[:]) {
			// Both bindings stay with the assembly this member already signed. A different assembly here indicates an equivocating
			// assembler or a revived state.
			if !m.warned[st.view] {
				if m.warned == nil {
					m.warned = map[uint64]bool{}
				}
				m.warned[st.view] = true
				m.log().Warn("VR handoff member: the service holds another assembly of a view this member signed; nothing new is signed and nothing is sent for it",
					"intent", fmt.Sprintf("%x", st.digest[:8]), "view", st.view, "signed", pv.CandidateDigest[:16], "held", hex.EncodeToString(cd[:8]))
			}
			return nil // nothing is admitted or sent for it: a readiness is sent only over the assembly this node's service holds
		}
		saved = pv.Readiness
		if separate {
			saved = pv.SupportReadiness
		} else if saved == "" {
			return fmt.Errorf("%w: empty persisted readiness of view %d", ErrMember, st.view)
		}
	}
	if saved != "" {
		// An existing signature for this binding is re-offered byte for byte.
		raw, err := hex.DecodeString(saved)
		if err != nil {
			return fmt.Errorf("%w: persisted readiness of view %d: %w", ErrMember, st.view, err)
		}
		r, err := handoffview.DecodeReadiness(raw)
		if err != nil {
			return fmt.Errorf("%w: persisted readiness of view %d: %w", ErrMember, st.view, err)
		}
		if m.cfg.Custody != nil {
			// a key in custody re-offers only while the readiness admission holds, and only over the staged candidate
			if err := m.cfg.Custody.Admitted(); err != nil {
				m.log().Debug("VR handoff member: the saved readiness is not re-offered: the readiness admission does not hold", "view", st.view, "error", err)
				return nil
			}
			if !m.stagedFirst(st, cd) {
				return nil
			}
		}
		if err := m.release(st, r, lastSent); err != nil {
			return err
		}
		if st.successor && m.svc.tokenValid(st.tok) {
			if err := m.stage(st, st.body, cd); err != nil {
				m.log().Warn("VR handoff member: staging the candidate failed", "error", err)
			}
		}
		return nil
	}
	body := st.body
	cs, missing, err := m.commitments(st)
	if err != nil {
		return fmt.Errorf("%w: support commitments: %w", ErrMember, err)
	}
	if len(missing) > 0 {
		if st.successor {
			for _, a := range missing {
				if !m.upgrade[a.RuleID] {
					if m.upgrade == nil {
						m.upgrade = map[vrword.Word]bool{}
					}
					m.upgrade[a.RuleID] = true
					m.log().Warn("VR handoff member: UpgradeRequired: the committed schedule holds a rule this binary does not implement; this node signs no readiness (it does not support it)",
						"ruleId", fmt.Sprintf("%x", a.RuleID[:8]), "releaseDigest", fmt.Sprintf("%x", a.ReleaseDigest[:8]), "rootEpoch", a.RootEpoch, monitoring.Event(monitoring.EvVRUpgradeRequired))
				}
			}
			return nil
		}
		// An incumbent support binding sends what it supports.
	}
	if st.supportOnly && len(cs) == 0 {
		return nil // no rule needs this binding's support
	}
	if m.cfg.Custody != nil && !m.stagedFirst(st, cd) {
		return nil
	}
	// The decision, the signature and the durable record are one step, serialized with the committed-state transition: the service's lock is
	// held from the state check to the end of the write, so no committed update (a view advancing, an intent dying, a Prepare, a support
	// basis change) lands between the check and the record, and no signing call of the old state happens after the update. The signing, the
	// verification and the write touch no service state, so holding the lock across them cannot deadlock; the committed update waits for them
	// (a signature and one fsync).
	var r vrhandoff.Readiness
	var cfgErr error
	valid, err := m.svc.underToken(st.tok, func() error {
		var err error
		if m.cfg.Custody != nil {
			r, err = m.cfg.Custody.Readiness(*st.assembly, st.intent.Attempt, body, st.trustBase, cs, separate)
		} else {
			r, err = vrhandoff.SignReadiness(st.intent, *st.assembly, body, m.cfg.Self, st.trustBase, cs, m.cfg.RootSigner)
		}
		if err != nil {
			return fmt.Errorf("%w: %w", ErrMember, err)
		}
		// what is made durable verifies exactly as every root will judge it
		if err := vrhandoff.VerifyReadiness(st.intent, *st.assembly, body, st.self, st.trustBase, r); err != nil {
			cfgErr = fmt.Errorf("%w: this node's own readiness does not verify: %w", ErrMember, err)
			return cfgErr
		}
		if st.successor {
			if err := vradmit.VerifySuccessorSupport(st.schedule, st.rootEpoch+1, st.intent.Network, st.table, st.self, r.Commitments); err != nil {
				cfgErr = fmt.Errorf("%w: this node's own readiness lacks the support the gate needs: %w", ErrMember, err)
				return cfgErr
			}
		}
		enc, err := r.Encode()
		if err != nil {
			return err
		}
		if separate {
			oldVersion := m.file.Version
			// Older binaries must not open and silently truncate the second signature.
			m.file.Version = memberFileVersion
			pv.SupportReadiness = hex.EncodeToString(enc)
			if err := m.persist(); err != nil {
				pv.SupportReadiness, m.file.Version = "", oldVersion
				return fmt.Errorf("%w: persisting incumbent support for the signed view: %w", ErrMember, err)
			}
			return nil
		}
		mi.Views = append(mi.Views, memberView{View: st.view, CandidateDigest: hex.EncodeToString(cd[:]), Readiness: hex.EncodeToString(enc)})
		if err := m.persist(); err != nil { // (intent, view, candidate digest) is durable before the readiness is released
			mi.Views = mi.Views[:len(mi.Views)-1]
			return fmt.Errorf("%w: persisting the signed view: %w", ErrMember, err)
		}
		return nil
	})
	if !valid {
		return nil // the committed state moved on since this step's snapshot: nothing was signed over it
	}
	if err != nil {
		return err
	}
	m.log().Info("VR handoff member: readiness", "intent", fmt.Sprintf("%x", st.digest[:8]), "view", st.view, "commitments", len(cs), monitoring.Event(monitoring.EvVRMemberReady))
	*lastSent = time.Time{}
	if err := m.release(st, r, lastSent); err != nil {
		return err
	}
	if st.successor && m.svc.tokenValid(st.tok) {
		if err := m.stage(st, st.body, cd); err != nil {
			m.log().Warn("VR handoff member: staging the candidate failed", "error", err)
		}
	}
	return nil
}

// underToken runs fn while the service holds exactly the state tok names (the intent, its committed view, no Prepare, the support basis),
// serialized with every committed-state update: it reports false without running fn when the state moved on. fn must not call back into the
// service.
func (s *Service) underToken(t stateToken, fn func() error) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.tokenValidLocked(t) {
		return false, nil
	}
	return true, fn()
}

// SuccessorState is the current intent, its committed view and whether self is one of its successors, read in one snapshot (an incumbent or a
// K member that is no successor is not one).
func (s *Service) SuccessorState(self string) (intent [32]byte, view uint64, successor, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cur == nil {
		return intent, 0, false, false
	}
	_, successor = s.cur.byRoot[self]
	return s.cur.digest, s.cur.view, successor, true
}

// ExchangeOpen is whether this root's readiness exchange is still open, so that it keeps pulling stage sets: while no certificate is held, or
// one is held but the Prepare plan still waits for K support. After a committed Prepare, a root missing its certificate or proof keeps pulling.
func (s *Service) ExchangeOpen() bool {
	s.mu.Lock()
	st := s.cur
	if st == nil {
		s.mu.Unlock()
		return false
	}
	prepared, held := st.prepared, st.iret != nil
	quorum := held && st.iret.readiness != nil
	missingProof := quorum && st.frozenParent != ([32]byte{}) && st.iret.PreparedWitnessAt(st.frozenParent, st.frozenRoot) == nil
	collecting := quorum && len(st.iret.Certificate.Readiness) < len(st.successors)
	s.mu.Unlock()
	if prepared {
		if quorum {
			_, eligible := s.Prepared()
			return missingProof || !eligible
		}
		return !held
	}
	if !held || collecting {
		return true
	}
	_, ready := s.Plan()
	return !ready
}

// exchangePending is whether the readiness exchange is still open for this binding. An incumbent re-sends its separate support until
// a Prepare is committed or the intent changes: it cannot know whether the other roots hold it (its own plan becoming ready says nothing of
// theirs), and a Prepare ends every step. A successor stops once its own certificate is complete and its plan holds the K support (the stage
// pull recovers what others miss).
func (m *Member) exchangePending(st memberState) bool {
	if st.supportOnly || !st.complete {
		return true
	}
	return m.svc.ExchangeOpen()
}

// verifyOwn verifies a readiness as every root will judge it under the committed state of the snapshot: the envelope, receipt and
// commitments over the held assembly, body and trust base, and the support the gate needs of a successor.
func (m *Member) verifyOwn(st memberState, r vrhandoff.Readiness) error {
	if st.assembly == nil {
		return errors.New("no assembly is held")
	}
	if err := vrhandoff.VerifyReadiness(st.intent, *st.assembly, st.body, st.self, st.trustBase, r); err != nil {
		return err
	}
	if st.successor {
		return vradmit.VerifySuccessorSupport(st.schedule, st.rootEpoch+1, st.intent.Network, st.table, st.self, r.Commitments)
	}
	return vradmit.CommitmentsInScope(st.schedule, st.intent.Network, r.Commitments)
}

// release admits a signed readiness into this node's own service and sends it, atomically with the committed state it was decided over: a
// state that moved on suppresses the release (the durable record stays), and a message the local service did not admit is never sent. The
// readiness is verified in full under the current committed state first, a saved one included: a readiness the current state does not verify
// (altered bytes, a support basis that changed since it was signed) is never admitted or sent. It is re-sent until the exchange is settled:
// the successors' certificate is complete AND the Prepare plan holds the K support it waits for (a K member's support can come after the
// certificate), or a Prepare is committed.
func (m *Member) release(st memberState, r vrhandoff.Readiness, lastSent *time.Time) error {
	// a saved readiness is released without a new signature, so the signer's own fence is asked here as well (bft-core#1611): a root that holds
	// its signatures -- a recorded signing conflict, a start that has not compared its state yet -- neither signs nor re-offers one
	if err := m.signingAdmitted(); err != nil {
		m.log().Debug("VR handoff member: the readiness is not released: this root's signing fence holds", "view", st.view, "error", err)
		return nil
	}
	if err := m.verifyOwn(st, r); err != nil {
		m.log().Warn("VR handoff member: a readiness this node signed does not verify under the current committed state; it is not released",
			"intent", fmt.Sprintf("%x", st.digest[:8]), "view", st.view, "error", err)
		return nil
	}
	o, err := m.svc.releaseOwn(st.tok, m.cfg.Self, Message{Readiness: &r})
	if errors.Is(err, errStaleState) {
		m.log().Debug("VR handoff member: the committed state moved on; the signed readiness is kept, not released", "view", st.view)
		return nil
	}
	if !sendable(o) {
		return fmt.Errorf("%w: this node's own readiness is not admitted (%s): %v", ErrMember, o, err)
	}
	if m.exchangePending(st) && m.cfg.Now().Sub(*lastSent) >= ResendEvery {
		*lastSent = m.cfg.Now()
		m.log().Debug("VR handoff member: readiness sent", "intent", fmt.Sprintf("%x", st.digest[:8]), "view", st.view)
		m.send(Message{Readiness: &r})
	}
	return nil
}

// SigningAdmitter is a root signer that can say whether it may release a statement now: the root node's signing fence (bft-core#1611). A signer that
// is not one admits everything its signature does.
type SigningAdmitter interface {
	SigningAdmitted() error
}

// signingAdmitted asks the root signer's fence, when it has one, whether a statement of this root's key may be released now.
func (m *Member) signingAdmitted() error {
	if a, ok := m.cfg.RootSigner.(SigningAdmitter); ok {
		return a.SigningAdmitted()
	}
	return nil
}

// stagedFirst stages the exact candidate of a successor member whose key is in custody before its readiness is issued or re-offered: a
// successor counts toward readiness only once its node holds the candidate it declares ready for. It reports whether the member may go on.
func (m *Member) stagedFirst(st memberState, cd [32]byte) bool {
	if !st.successor {
		return true
	}
	if !m.svc.tokenValid(st.tok) {
		return false
	}
	if err := m.stage(st, st.body, cd); err != nil {
		m.log().Warn("VR handoff member: the candidate is not staged; no readiness is issued or re-offered for it", "view", st.view, "error", err)
		return false
	}
	return true
}

// stage hands the verified candidate to the staging hook once per assembly.
func (m *Member) stage(st memberState, body q3format.BodyV3, cd [32]byte) error {
	if m.cfg.Stage == nil || m.staged == cd {
		return nil
	}
	if err := m.cfg.Stage(Staged{Intent: st.digest, Body: body, CandidateDigest: cd, Attempt: st.intent.Attempt, Identities: st.successors}); err != nil {
		return err
	}
	m.staged = cd
	m.log().Info("VR handoff member: candidate staged", "intent", fmt.Sprintf("%x", st.digest[:8]), "view", st.view, "body", fmt.Sprintf("%x", body.Identity()), monitoring.Event(monitoring.EvVRMemberStaged))
	return nil
}

// ReadinessRecord is one view a member signed a readiness in: the intent, the view, the one candidate and the readiness of each binding.
type ReadinessRecord struct {
	Intent          [32]byte
	View            uint64
	CandidateDigest [32]byte
	Readiness       []byte
	Support         []byte
}

// ReadinessRecords reads the views a member file holds signed readiness for, so that a root key's signing state can be transferred with them
// (a missing file holds none). A record that cannot be read is an error: the one-candidate-per-view decision must not be lost.
func ReadinessRecords(path string) ([]ReadinessRecord, error) {
	raw, err := os.ReadFile(path) // #nosec G304 -- the node's own state file
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var f memberFile
	if err := json.Unmarshal(raw, &f); err != nil {
		return nil, fmt.Errorf("%w: %s: %w", ErrMember, path, err)
	}
	var out []ReadinessRecord
	for _, mi := range f.Intents {
		d, err := hex.DecodeString(mi.Intent)
		if err != nil || len(d) != 32 {
			return nil, fmt.Errorf("%w: %s: intent %q", ErrMember, path, mi.Intent)
		}
		for _, v := range mi.Views {
			cd, err := hex.DecodeString(v.CandidateDigest)
			if err != nil || len(cd) != 32 {
				return nil, fmt.Errorf("%w: %s: candidate of view %d", ErrMember, path, v.View)
			}
			r := ReadinessRecord{Intent: [32]byte(d), View: v.View, CandidateDigest: [32]byte(cd)}
			if r.Readiness, err = hex.DecodeString(v.Readiness); err != nil {
				return nil, fmt.Errorf("%w: %s: readiness of view %d", ErrMember, path, v.View)
			}
			if r.Support, err = hex.DecodeString(v.SupportReadiness); err != nil {
				return nil, fmt.Errorf("%w: %s: support readiness of view %d", ErrMember, path, v.View)
			}
			if len(r.Readiness) == 0 && len(r.Support) == 0 {
				continue
			}
			out = append(out, r)
		}
	}
	return out, nil
}
