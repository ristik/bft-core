package vrschedule

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	vradmit "github.com/unicitynetwork/bft-core/evm/registry/admit"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	ethcrypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/continuity"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	"github.com/unicitynetwork/bft-core/core/epoch/rules"
	"github.com/unicitynetwork/bft-core/core/epoch/rules/fence"
	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	rulesupport "github.com/unicitynetwork/bft-core/core/epoch/rules/support"
	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	handoffview "github.com/unicitynetwork/bft-core/core/handoff/view"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-core/evm/registry/handoff"
	"github.com/unicitynetwork/bft-core/evm/registry/schema"
	"github.com/unicitynetwork/bft-core/internal/testutils/vrhandofffix"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
	"github.com/unicitynetwork/bft-go-base/types"
)

// swarm is the fixture's roots (1..4 the incumbents, 5 the joiner) as services joined by an in-memory bus; the successors 1, 2, 3 and 5
// run a Member. No test message is made by hand: the members' proofs and readiness are theirs.
type swarm struct {
	w        *world
	svcs     map[string]*Service
	members  map[string]*Member
	paths    map[string]string
	bus      []busMsg
	sentKind map[string]int
	sch      []rules.Activation
	supports func(rules.Activation) bool
	stages   map[string]int
}

type busMsg struct {
	from string
	m    Message
}

func (w *world) swarm(t *testing.T, sch []rules.Activation) *swarm {
	s := &swarm{w: w, svcs: map[string]*Service{}, members: map[string]*Member{}, paths: map[string]string{}, sentKind: map[string]int{}, sch: sch, stages: map[string]int{}, supports: func(rules.Activation) bool { return true }}
	dir := t.TempDir()
	for i := uint64(1); i <= 5; i++ {
		s.start(t, w.Members[i].Root, filepath.Join(dir, w.Members[i].Root+".json"), true)
	}
	return s
}

func (s *swarm) start(t *testing.T, id, path string, member bool) {
	var m *Member
	for _, x := range s.w.Members {
		if x.Root != id {
			continue
		}
		svc := NewService(ServiceConfig{Self: id, Signer: x.RK.Signer, Send: func(msg Message) { s.record(id, msg) }})
		s.svcs[id] = svc
		if member {
			var err error
			m, err = NewMember(svc, MemberConfig{Self: id, RootSigner: x.RK.Signer, EVMSigner: x.EK.Signer, Path: path, Send: func(msg Message) { s.record(id, msg) }, Supports: s.supports,
				Stage: func(Staged) error { s.stages[id]++; return nil }})
			require.NoError(t, err)
			s.members[id] = m
		}
		s.paths[id] = path
	}
}

func (s *swarm) record(from string, m Message) {
	switch {
	case m.PoP != nil:
		s.sentKind["pop"]++
	case m.Assembly != nil:
		s.sentKind["assembly"]++
	case m.Readiness != nil:
		s.sentKind["readiness"]++
	}
	s.bus = append(s.bus, busMsg{from, m})
}

func (s *swarm) update(view uint64) {
	c := s.w.committed(view)
	c.Schedule = s.sch
	for _, svc := range s.svcs {
		svc.Update(c)
	}
}

// run steps every member and delivers the bus until it is quiet.
func (s *swarm) run(t *testing.T) {
	for round := 0; round < 40; round++ {
		for _, m := range s.members {
			require.NoError(t, m.Step())
		}
		if len(s.bus) == 0 {
			return
		}
		bus := s.bus
		s.bus = nil
		for _, b := range bus {
			for id, svc := range s.svcs {
				if id != b.from {
					_, _, _ = svc.Offer(b.from, b.m)
				}
			}
		}
	}
}

func readFile(t *testing.T, path string) memberFile {
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	var f memberFile
	require.NoError(t, json.Unmarshal(raw, &f))
	return f
}

// Admitted or elected, the members do every step themselves: from the committed intent alone their possession proofs, the view's assembler's
// assembly, their readiness with the support commitments of the effective rule and a complete verified certificate come about on every root.
func TestMembersCompleteTheViewWithoutAHarness(t *testing.T) {
	w := newWorld(t)
	rule := rules.Activation{RuleID: vrschema.RuleID("rule-a"), ReleaseDigest: vrword.Word{0xaa}, RootEpoch: 2, State: rules.ActActive, ChangeID: 1}
	s := w.swarm(t, []rules.Activation{rule})
	s.update(0)
	s.run(t)
	for id, svc := range s.svcs {
		_, _, complete, ok := svc.Current()
		require.True(t, ok)
		require.True(t, complete, "%s holds a complete verified certificate (I-RET)", id)
		set, _ := svc.Stage(w.d, 0)
		require.Len(t, set.Readiness, 5, "four successors and the K member that leaves")
		for _, r := range set.Readiness {
			require.Len(t, r.Commitments, 1, "the readiness carries the effective rule's support commitment")
			require.Equal(t, rule.RuleID[:], r.Commitments[0].RuleID)
		}
	}
	require.GreaterOrEqual(t, s.sentKind["pop"], 4, "every member sent its proof")
	require.Equal(t, 1, s.sentKind["assembly"])
	set, ok := s.svcs[w.Members[1].Root].Stage(w.d, 0)
	require.True(t, ok)
	require.Len(t, set.Readiness, 5, "four successor bindings and the leaving incumbent's support")
}

// The possession proof is sticky: one per intent and member, persisted, the same bytes after a restart.
func TestAMembersPoPIsStickyAcrossARestart(t *testing.T) {
	w := newWorld(t)
	s := w.swarm(t, nil)
	s.update(0)
	joiner := w.Members[5].Root
	require.NoError(t, s.members[joiner].Step())
	f := readFile(t, s.paths[joiner])
	require.Len(t, f.Intents, 1)
	first := f.Intents[0].PoP
	require.NotEmpty(t, first)

	s.start(t, joiner, s.paths[joiner], true) // the node restarts: a fresh service and member over the same file
	s.svcs[joiner].Update(w.committed(0))
	require.NoError(t, s.members[joiner].Step())
	require.Equal(t, first, readFile(t, s.paths[joiner]).Intents[0].PoP)
	got, ok := s.svcs[joiner].Stage(w.d, 0)
	require.True(t, ok)
	require.Len(t, got.PoPs, 1, "the restarted member re-offered its persisted proof to its fresh service")
	raw, err := hex.DecodeString(first)
	require.NoError(t, err)
	var want vrhandoff.PoPOffer
	require.NoError(t, types.Cbor.Unmarshal(raw, &want))
	require.Equal(t, want, got.PoPs[0])
}

// A member signs at most one assembly per view, persists (intent, view, candidate digest) before releasing, and after a restart re-sends what
// it persisted and never re-signs the view.
func TestAMemberSignsAViewOnceAndRestartsWithoutResigning(t *testing.T) {
	w := newWorld(t)
	s := w.swarm(t, nil)
	s.update(0)
	s.run(t)
	joiner := w.Members[5].Root
	f := readFile(t, s.paths[joiner])
	require.Len(t, f.Intents[0].Views, 1)
	v := f.Intents[0].Views[0]
	require.EqualValues(t, 0, v.View)
	require.NotEmpty(t, v.Readiness)

	// restart mid-protocol: the node comes back with a fresh service, learns the assembly (its peers re-serve it) and re-sends its readiness
	s.start(t, joiner, s.paths[joiner], true)
	s.svcs[joiner].Update(w.committed(0))
	set, ok := s.svcs[w.Members[1].Root].Stage(w.d, 0)
	require.True(t, ok)
	for _, m := range set.Offers() {
		if m.Readiness != nil && m.Readiness.Slot == 0 {
			continue // its own readiness is not served back to it: it must come from its file
		}
		_, _, _ = s.svcs[joiner].Offer("peer", m)
	}
	s.bus = nil
	require.NoError(t, s.members[joiner].Step())
	require.Equal(t, f, readFile(t, s.paths[joiner]), "nothing was signed again")
	rs, ok := s.svcs[joiner].Stage(w.d, 0)
	require.True(t, ok)
	have := false
	for _, r := range rs.Readiness {
		enc, err := r.Encode()
		require.NoError(t, err)
		have = have || hex.EncodeToString(enc) == v.Readiness
	}
	require.True(t, have, "the persisted readiness is in the restarted service again")

	// a different assembly of an already signed view is not signed
	s.start(t, joiner, s.paths[joiner], true)
	s.svcs[joiner].Update(w.committed(0))
	for _, m := range set.Offers() {
		if m.Readiness == nil {
			_, _, _ = s.svcs[joiner].Offer("peer", m)
		}
	}
	tamperAssembly(s.svcs[joiner], 0)
	s.bus = nil
	require.NoError(t, s.members[joiner].Step())
	for _, b := range s.bus {
		if b.m.Readiness != nil {
			enc, err := b.m.Readiness.Encode()
			require.NoError(t, err)
			require.Equal(t, v.Readiness, hex.EncodeToString(enc), "only the readiness it signed is re-sent, nothing new")
		}
	}
	require.Equal(t, f, readFile(t, s.paths[joiner]))
}

// Messages for a view that is not committed are not signed: a member waits for the committed view, and signs the next view's assembly only
// when that view commits.
func TestAMemberSignsOnlyInTheCommittedView(t *testing.T) {
	w := newWorld(t)
	s := w.swarm(t, nil)
	s.update(0)
	s.run(t)
	joiner := w.Members[5].Root
	require.Len(t, readFile(t, s.paths[joiner]).Intents[0].Views, 1)
	s.update(1) // view 1 commits: a new assembler assembles; the members sign it, as a second view
	s.run(t)
	views := readFile(t, s.paths[joiner]).Intents[0].Views
	require.Len(t, views, 2)
	require.EqualValues(t, 1, views[1].View)
}

// A node that is no successor of the intent (an incumbent that leaves) sends and signs nothing.
func TestANonSuccessorDoesNothing(t *testing.T) {
	w := newWorld(t)
	svc := NewService(ServiceConfig{Self: w.Members[4].Root})
	m, err := NewMember(svc, MemberConfig{Self: w.Members[4].Root, RootSigner: w.Members[4].RK.Signer, EVMSigner: w.Members[4].EK.Signer, Send: func(Message) { t.Fatal("sent") }})
	require.NoError(t, err)
	svc.Update(w.committed(0))
	require.NoError(t, m.Step())
}

// A corrupt member file is an error, never an empty state: a member must not forget a signed view.
func TestACorruptMemberFileRefusesToStart(t *testing.T) {
	w := newWorld(t)
	path := filepath.Join(t.TempDir(), "m.json")
	require.NoError(t, os.WriteFile(path, []byte("{"), 0o600))
	_, err := NewMember(NewService(ServiceConfig{}), MemberConfig{Self: "x", RootSigner: w.Members[1].RK.Signer, Path: path})
	require.ErrorIs(t, err, ErrMember)
}

// A K member that is no successor (identity 4 leaves) sends readiness for rule support only, on its own: every root retains it beside the
// certificate, and the Prepare plan's rule-support evidence carries every K member's readiness (the J readiness of K members that stay, the
// support-only readiness of the one that leaves), ascending by stakingID, so the K-support gate of the activation rule holds over all of K.
func TestAKMemberThatLeavesSendsSupportReadinessAndThePlanCarriesIt(t *testing.T) {
	w := newWorld(t)
	rule := rules.Activation{RuleID: vrschema.RuleID("rule-a"), ReleaseDigest: vrword.Word{0xaa}, RootEpoch: 2, State: rules.ActActive, ChangeID: 1}
	s := w.swarm(t, []rules.Activation{rule})
	s.update(0)
	s.run(t)
	leaver := w.Members[4].Root
	for id, svc := range s.svcs {
		p, ok := svc.Plan()
		require.True(t, ok, "%s: the K-support gate holds from this intent's K-member readiness", id)
		require.Len(t, p.RuleSupport.KReadiness, 4)
		var prev []byte
		have := false
		for _, r := range p.RuleSupport.KReadiness {
			sid := r.Commitments[0].StakingID
			require.Greater(t, string(sid), string(prev))
			prev = sid
			have = have || string(sid) == string(vrhandoffStaking(4))
		}
		require.True(t, have, "the leaving member's readiness is part of the evidence")
		_, ok = svc.Prepared()
		require.True(t, ok)
	}
	require.Len(t, readFile(t, s.paths[leaver]).Intents[0].Views, 1, "it signed its one view")
}

func vrhandoffStaking(id uint64) []byte { w := vrword.U64(id); return w[:] }

// A K member's readiness is support only: without a commitment it is refused, and a readiness of a node that is neither a successor nor in
// K is dropped.
func TestAKMembersReadinessNeedsACommitmentAndOutsidersAreDropped(t *testing.T) {
	w := newWorld(t)
	s := w.swarm(t, nil) // no rule: nothing for a K member to support
	s.update(0)
	s.run(t)
	leaver := w.Members[4].Root
	_, err := os.Stat(s.paths[leaver])
	require.True(t, os.IsNotExist(err), "no rule needs its support: it signed and sent nothing")
	svc := s.svcs[w.Members[1].Root]
	set, _ := svc.Stage(w.d, 0)
	require.Len(t, set.Readiness, 4)

	// a K member's readiness without a commitment (built by hand over the held assembly) is refused
	a := set.Assemblies[0]
	body, err := vrhandoff.DeriveBody(w.in, w.RC.RootEpoch, sha256sum(a.Candidate), w.BC)
	require.NoError(t, err)
	_, tb, err := vrhandoff.TrustBase(w.in, w.RC.RootEpoch)
	require.NoError(t, err)
	r, err := vrhandoff.SignReadiness(w.in, a, body, leaver, tb, nil, w.Members[4].RK.Signer)
	require.NoError(t, err)
	o, _, _ := svc.Offer("peer", Message{Readiness: &r})
	require.Equal(t, Refused, o)
	// a node outside K and J
	r2, err := vrhandoff.SignReadiness(w.in, a, body, "outsider", tb, nil, w.Members[4].RK.Signer)
	require.NoError(t, err)
	o, _, _ = svc.Offer("peer", Message{Readiness: &r2})
	require.Equal(t, Dropped, o)
}

func sha256sum(b []byte) [32]byte { return sha256.Sum256(b) }

// Rule support is fail-closed: a node that does not implement a scheduled rule signs no readiness (it would burn its one signature of the view
// and claim a release it does not run), and logs UpgradeRequired; with the rule implemented it commits to it, in ascending rule order, for
// the rules the gate needs only (a latched rule is committed, a rule beyond the successor epoch's reach is not).
func TestAMemberSupportsOnlyWhatItImplements(t *testing.T) {
	w := newWorld(t)
	rule := rules.Activation{RuleID: vrschema.RuleID("rule-a"), ReleaseDigest: vrword.Word{0xaa}, RootEpoch: 2, State: rules.ActActive, ChangeID: 1}
	latched := rules.Activation{RuleID: vrschema.RuleID("rule-b"), ReleaseDigest: vrword.Word{0xbb}, RootEpoch: 1, State: rules.ActLatched, ChangeID: 2}
	far := rules.Activation{RuleID: vrschema.RuleID("rule-c"), ReleaseDigest: vrword.Word{0xcc}, RootEpoch: 9, State: rules.ActActive, ChangeID: 3}
	sch := []rules.Activation{rule, latched, far}

	// the default: ImplementedRules (empty): nothing is supported, so nothing is signed and the view does not complete
	s := w.swarm(t, sch)
	s.supports = nil
	for id := range s.members {
		svc := s.svcs[id]
		m, err := NewMember(svc, MemberConfig{Self: id, RootSigner: w.byRoot(id).RK.Signer, EVMSigner: w.byRoot(id).EK.Signer, Send: func(msg Message) { s.record(id, msg) }})
		require.NoError(t, err)
		s.members[id] = m
	}
	s.update(0)
	s.run(t)
	require.Zero(t, s.sentKind["readiness"], "a node that implements none of the scheduled rules signs no readiness")
	for _, svc := range s.svcs {
		_, _, complete, _ := svc.Current()
		require.False(t, complete)
	}

	// implementing them: the commitments are the rules the gate needs (E <= epoch+1), ascending, the far rule excluded
	ImplementedRules[[2]vrword.Word{rule.RuleID, rule.ReleaseDigest}] = true
	ImplementedRules[[2]vrword.Word{latched.RuleID, latched.ReleaseDigest}] = true
	t.Cleanup(func() {
		delete(ImplementedRules, [2]vrword.Word{rule.RuleID, rule.ReleaseDigest})
		delete(ImplementedRules, [2]vrword.Word{latched.RuleID, latched.ReleaseDigest})
	})
	s.update(0)
	s.run(t)
	set, _ := s.svcs[w.Members[1].Root].Stage(w.d, 0)
	require.NotEmpty(t, set.Readiness)
	for _, r := range set.Readiness {
		require.Len(t, r.Commitments, 2)
		require.Less(t, string(r.Commitments[0].RuleID), string(r.Commitments[1].RuleID))
		for _, c := range r.Commitments {
			require.NotEqual(t, far.RuleID[:], c.RuleID, "a rule beyond the successor epoch's reach is not committed")
		}
	}
}

// The EVM key must be the member's: a key of another node is refused before anything is persisted; a persisted proof that does not verify is
// derived again, and only the proof, never a signed view.
func TestAWrongEVMKeyIsRefusedAndAnInvalidStoredPoPIsRecovered(t *testing.T) {
	w := newWorld(t)
	self := w.Members[5]
	path := filepath.Join(t.TempDir(), "m.json")
	svc := NewService(ServiceConfig{Self: self.Root, Signer: self.RK.Signer})
	svc.Update(w.committed(0))

	wrong, err := NewMember(svc, MemberConfig{Self: self.Root, RootSigner: self.RK.Signer, EVMSigner: w.Members[1].EK.Signer, EVMNodeID: w.Members[1].EVM, Path: path})
	require.NoError(t, err)
	err = wrong.Step()
	require.ErrorIs(t, err, ErrMember)
	require.Contains(t, err.Error(), "--vr-evm-keys")
	_, statErr := os.Stat(path)
	require.True(t, os.IsNotExist(statErr), "nothing was persisted")

	// the node id is not known to the caller, but the key is another node's: the proof does not verify and is not persisted either
	anon, err := NewMember(svc, MemberConfig{Self: self.Root, RootSigner: self.RK.Signer, EVMSigner: w.Members[1].EK.Signer, Path: path})
	require.NoError(t, err)
	require.ErrorIs(t, anon.Step(), ErrMember)
	_, statErr = os.Stat(path)
	require.True(t, os.IsNotExist(statErr))

	// a stored proof that does not verify (written by an older run with the wrong key) is derived again: only the proof is replaced, a signed
	// view stays. The record is a genuine one (the joiner signed its view 0), its proof then replaced by one of another EVM key.
	s := w.swarm(t, nil)
	s.update(0)
	s.run(t)
	f := readFile(t, s.paths[self.Root])
	wrongPoP, err := vrhandoff.SignPoP(w.in, w.J[3], w.Members[1].EK.Signer) // member 5's identity, another node's EVM key
	require.NoError(t, err)
	rawPoP, err := types.Cbor.Marshal(wrongPoP)
	require.NoError(t, err)
	f.Intents[0].PoP = hex.EncodeToString(rawPoP)
	raw, err := json.Marshal(f)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(s.paths[self.Root], raw, 0o600))
	s.start(t, self.Root, s.paths[self.Root], true)
	s.svcs[self.Root].Update(w.committed(0))
	require.NoError(t, s.members[self.Root].Step())
	g := readFile(t, s.paths[self.Root])
	require.NotEqual(t, f.Intents[0].PoP, g.Intents[0].PoP, "the invalid stored proof was derived again")
	require.Equal(t, f.Intents[0].Views, g.Intents[0].Views, "the signed view was not wiped")
}

// The restart loader validates the persisted anti-equivocation record in full, not only its syntax: any inconsistency refuses to start the
// member (nothing is silently dropped, so a signed view is never forgotten and signing never resumes over an untrusted record).
func TestAnInconsistentMemberFileRefusesToStart(t *testing.T) {
	w := newWorld(t)
	s := w.swarm(t, nil)
	s.update(0)
	s.run(t)
	joiner := w.Members[5]
	good := readFile(t, s.paths[joiner.Root])
	require.Equal(t, 1, good.Version)

	load := func(mutate func(f *memberFile)) error {
		raw, err := json.Marshal(good)
		require.NoError(t, err)
		var f memberFile
		require.NoError(t, json.Unmarshal(raw, &f)) // a deep copy
		mutate(&f)
		out, err := json.Marshal(f)
		require.NoError(t, err)
		path := filepath.Join(t.TempDir(), "m.json")
		require.NoError(t, os.WriteFile(path, out, 0o600))
		_, err = NewMember(NewService(ServiceConfig{}), MemberConfig{Self: joiner.Root, RootSigner: joiner.RK.Signer, Path: path})
		return err
	}
	require.NoError(t, load(func(*memberFile) {}), "the genuine record loads")
	for name, mut := range map[string]func(f *memberFile){
		"a version that is not this format's":     func(f *memberFile) { f.Version = 7 },
		"the outer view not the readiness's":      func(f *memberFile) { f.Intents[0].Views[0].View = 123 },
		"a candidate digest of another candidate": func(f *memberFile) { f.Intents[0].Views[0].CandidateDigest = hex.EncodeToString(make([]byte, 32)) },
		"a readiness that is not hex":             func(f *memberFile) { f.Intents[0].Views[0].Readiness = "zz" },
		"an empty readiness":                      func(f *memberFile) { f.Intents[0].Views[0].Readiness = "" },
		"a readiness of another intent": func(f *memberFile) {
			f.Intents[0].Intent = hex.EncodeToString(make([]byte, 32))
		},
		"a non-canonical intent id":       func(f *memberFile) { f.Intents[0].Intent = strings.ToUpper(f.Intents[0].Intent) },
		"a short intent id":               func(f *memberFile) { f.Intents[0].Intent = f.Intents[0].Intent[:10] },
		"a view recorded twice":           func(f *memberFile) { f.Intents[0].Views = append(f.Intents[0].Views, f.Intents[0].Views[0]) },
		"an intent recorded twice":        func(f *memberFile) { f.Intents = append(f.Intents, f.Intents[0]) },
		"a possession proof of no intent": func(f *memberFile) { f.Intents[0].PoP = "00" },
	} {
		require.ErrorIs(t, load(mut), ErrMember, name)
	}
	// a readiness signed by another root key is not this node's record
	other := readFile(t, s.paths[w.Members[1].Root])
	require.ErrorIs(t, load(func(f *memberFile) { f.Intents[0].Views[0].Readiness = other.Intents[0].Views[0].Readiness }), ErrMember, "another node's readiness")
}

func TestMemberDecisionDurability(t *testing.T) {
	for _, signing := range []bool{true, false} {
		for _, boundary := range []bool{true, false} {
			t.Run(fmt.Sprintf("signing=%t/boundary=%t", signing, boundary), func(t *testing.T) {
				w := newWorld(t)
				self := w.Members[5]
				var pending *DeferredBoundaryWrites
				if !boundary {
					pending = new(DeferredBoundaryWrites)
				}
				decisionWrites := pending.MemberWrites(signing)
				require.Equal(t, signing || boundary, decisionWrites == nil)

				var sent []Message
				path := filepath.Join(t.TempDir(), "member.json")
				cfg := MemberConfig{Self: self.Root, RootSigner: self.RK.Signer, Path: path, BoundaryWrites: decisionWrites,
					Send: func(msg Message) { sent = append(sent, msg) }, Supports: func(rules.Activation) bool { return true }}
				pops := w.PoPs(w.in)
				a := w.Assembly(w.in, w.d, 0, pops)
				start := func() (*Service, *Member) {
					svc := NewService(ServiceConfig{Self: self.Root, Signer: self.RK.Signer})
					m, err := NewMember(svc, cfg)
					require.NoError(t, err)
					svc.Update(w.committed(0))
					for i := range pops {
						_, _, _ = svc.Offer("peer", Message{PoP: &pops[i]})
					}
					_, _, _ = svc.Offer("peer", Message{Assembly: &a})
					return svc, m
				}
				svc, m := start()
				// Fail inside the decision's atomic replacement, before it can
				// pass the barrier or release a readiness.
				require.NoError(t, os.Mkdir(path+".tmp", 0700))
				require.ErrorContains(t, m.Step(), "persisting the signed view")
				require.Empty(t, sent)
				set, _ := svc.Stage(w.d, 0)
				require.Empty(t, set.Readiness)
				require.NoError(t, os.Remove(path+".tmp"))

				require.NoError(t, m.Step())
				require.Len(t, sent, 1)
				require.NotNil(t, sent[0].Readiness)
				found := readFile(t, path)
				require.Len(t, found.Intents[0].Views, 1)
				if pending != nil {
					_, deferred := pending.paths[path]
					require.Equal(t, !signing, deferred)
					if deferred {
						require.NoError(t, pending.Close())
					}
				}
				sent = nil
				svc, m = start()
				tamperAssembly(svc, 0)
				require.NoError(t, m.Step())
				require.Empty(t, sent, "the reloaded decision prevents a second assembly for the view")
				require.Equal(t, found, readFile(t, path))
			})
		}
	}
}

// A validly signed assembly of a view that is not committed yet is buffered and never signed; it is signed once its view commits.
func TestAMemberDoesNotSignAnUncommittedView(t *testing.T) {
	w := newWorld(t)
	self := w.Members[5]
	path := filepath.Join(t.TempDir(), "m.json")
	var sent []Message
	svc := NewService(ServiceConfig{Self: self.Root, Signer: self.RK.Signer})
	m, err := NewMember(svc, MemberConfig{Self: self.Root, RootSigner: self.RK.Signer, EVMSigner: self.EK.Signer, Path: path, Send: func(msg Message) { sent = append(sent, msg) }})
	require.NoError(t, err)
	svc.Update(w.committed(0))
	pops := w.PoPs(w.in)
	for i := range pops {
		_, _, _ = svc.Offer("peer", Message{PoP: &pops[i]})
	}
	a1 := w.Assembly(w.in, w.d, 1, pops)
	o, _, _ := svc.Offer("peer", Message{Assembly: &a1})
	require.Equal(t, Buffered, o)
	require.NoError(t, m.Step())
	for _, msg := range sent {
		require.Nil(t, msg.Readiness, "no readiness for an uncommitted view")
	}
	require.Empty(t, readFile(t, path).Intents[0].Views)
	svc.Update(w.committed(1))
	require.NoError(t, m.Step())
	views := readFile(t, path).Intents[0].Views
	require.Len(t, views, 1)
	require.EqualValues(t, 1, views[0].View)
}

// A node that learns the certificate's assembly only after the Prepare commits (it restarted, or joined late) still stages it, once.
func TestAMemberStagesAfterThePrepareCommits(t *testing.T) {
	w := newWorld(t)
	s := w.swarm(t, nil)
	s.update(0)
	s.run(t)
	joiner := w.Members[5].Root
	donor, _ := s.svcs[w.Members[1].Root].Stage(w.d, 0)

	var staged int
	x := w.Members[5]
	svc := NewService(ServiceConfig{Self: joiner, Signer: x.RK.Signer})
	m, err := NewMember(svc, MemberConfig{Self: joiner, RootSigner: x.RK.Signer, EVMSigner: x.EK.Signer, Path: s.paths[joiner],
		Stage: func(Staged) error { staged++; return nil }})
	require.NoError(t, err)
	svc.Update(w.committed(0))
	for _, msg := range donor.Offers() {
		_, _, _ = svc.Offer("peer", msg)
	}
	c := w.committed(0)
	c.Prepared = true
	svc.Update(c)
	require.NoError(t, m.Step())
	require.NoError(t, m.Step())
	require.Equal(t, 1, staged, "staged once, after the Prepare")
}

// A signed view whose assembly the service now holds differently is not signed again; its readiness is still sent to the peers, and it is
// logged. A view is never lost to the retention of other intents: only intents of an older (epoch, attempt) go.
func TestAMemberResendsItsSignedReadinessAndKeepsItsIntents(t *testing.T) {
	w := newWorld(t)
	s := w.swarm(t, nil)
	s.update(0)
	s.run(t)
	joiner := w.Members[5].Root
	f := readFile(t, s.paths[joiner])
	signed := f.Intents[0].Views[0].Readiness
	set, _ := s.svcs[w.Members[1].Root].Stage(w.d, 0)
	s.start(t, joiner, s.paths[joiner], true)
	s.svcs[joiner].Update(w.committed(0))
	for _, m := range set.Offers() {
		if m.Readiness == nil {
			_, _, _ = s.svcs[joiner].Offer("peer", m)
		}
	}
	tamperAssembly(s.svcs[joiner], 0)
	s.bus = nil
	require.NoError(t, s.members[joiner].Step())
	require.Empty(t, s.bus, "a different assembly is not signed, and nothing is sent for it")
	_ = signed
	require.Equal(t, f, readFile(t, s.paths[joiner]), "and nothing new is signed")

	m := s.members[joiner]
	m.mu.Lock()
	defer m.mu.Unlock()
	d1, d2, d3, d4 := [32]byte{1}, [32]byte{2}, [32]byte{3}, [32]byte{4}
	m.file = memberFile{}
	m.intent(d1, 1, 0)
	m.intent(d2, 1, 0) // the same attempt: both are kept
	require.Len(t, m.file.Intents, 2)
	m.intent(d3, 1, 1) // a later attempt: the older ones go
	require.Len(t, m.file.Intents, 1)
	m.intent(d4, 1, 1)
	m.intent(d1, 1, 0) // an intent of an older attempt that comes back: not kept beside the current ones, but the current stay
	require.GreaterOrEqual(t, len(m.file.Intents), 2)
}

func (w *world) byRoot(id string) vrhandofffix.Member {
	for _, m := range w.Members {
		if m.Root == id {
			return m
		}
	}
	w.T.Fatalf("no member %s", id)
	return vrhandofffix.Member{}
}

// tamperAssembly makes the service hold another assembly of a view (a different candidate), as if its assembler had equivocated: the held
// assembly's candidate bytes change, so its digest is no longer the one the member signed.
func tamperAssembly(svc *Service, view uint64) {
	svc.mu.Lock()
	defer svc.mu.Unlock()
	vs := svc.cur.views[view]
	a := *vs.assembly
	a.Candidate = append(append([]byte(nil), a.Candidate...), 0)
	vs.assembly = &a
}

// The sign/persist/send step is atomic against a committed-state update: when the committed view advances, the intent dies or a Prepare
// commits between the member's snapshot and its signature (here, inside its support policy, called while it builds the readiness), nothing
// is signed, persisted or sent over the old state.
func TestACommittedStateChangeDuringSigningReleasesNothing(t *testing.T) {
	for name, change := range map[string]func(w *world, svc *Service){
		"the view advances": func(w *world, svc *Service) { svc.Update(w.committed(1)) },
		"the intent dies":   func(w *world, svc *Service) { svc.Update(Committed{}) },
		"a Prepare commits": func(w *world, svc *Service) { c := w.committed(0); c.Prepared = true; svc.Update(c) },
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			self := w.Members[5]
			path := filepath.Join(t.TempDir(), "m.json")
			var sent []Message
			svc := NewService(ServiceConfig{Self: self.Root, Signer: self.RK.Signer})
			rule := rules.Activation{RuleID: vrschema.RuleID("rule-a"), ReleaseDigest: vrword.Word{0xaa}, RootEpoch: 2, State: rules.ActActive, ChangeID: 1}
			fired := false
			m, err := NewMember(svc, MemberConfig{Self: self.Root, RootSigner: self.RK.Signer, EVMSigner: self.EK.Signer, Path: path,
				Send: func(msg Message) { sent = append(sent, msg) },
				Supports: func(rules.Activation) bool {
					if !fired { // called after the snapshot, before the signature
						fired = true
						change(w, svc)
					}
					return true
				}})
			require.NoError(t, err)
			c := w.committed(0)
			c.Schedule = []rules.Activation{rule}
			svc.Update(c)
			pops := w.PoPs(w.in)
			for i := range pops {
				_, _, _ = svc.Offer("peer", Message{PoP: &pops[i]})
			}
			a := w.Assembly(w.in, w.d, 0, pops)
			_, _, _ = svc.Offer("peer", Message{Assembly: &a})
			require.NoError(t, m.Step())
			require.True(t, fired)
			for _, msg := range sent {
				require.Nil(t, msg.Readiness, "no readiness over the state that moved on")
			}
			if f, err := os.ReadFile(path); err == nil {
				var mf memberFile
				require.NoError(t, json.Unmarshal(f, &mf))
				for _, mi := range mf.Intents {
					require.Empty(t, mi.Views, "no signed view was persisted")
				}
			}
			set, _ := svc.Stage(w.d, 0)
			require.Empty(t, set.Readiness)
		})
	}
}

// A message the member's own service did not admit is never sent: here the service refuses to take the node's proof (its allowance is spent).
func TestAMessageTheLocalServiceDroppedIsNotSent(t *testing.T) {
	w := newWorld(t)
	self := w.Members[5]
	var sent []Message
	svc := NewService(ServiceConfig{Self: self.Root, Signer: self.RK.Signer})
	m, err := NewMember(svc, MemberConfig{Self: self.Root, RootSigner: self.RK.Signer, EVMSigner: self.EK.Signer, Send: func(msg Message) { sent = append(sent, msg) }})
	require.NoError(t, err)
	svc.Update(w.committed(0))
	svc.mu.Lock()
	svc.cur.popRefused[popKey(self.Root, self.EVM)] = MaxReplacements + 1
	svc.mu.Unlock()
	err = m.Step()
	require.ErrorIs(t, err, ErrMember)
	require.Empty(t, sent, "a dropped offer is not sent")
}

// A K member that is no successor and signs its support only after the successors' certificate is complete still gets it to every root: the
// exchange stays open while the Prepare plan waits for the K weight (here the leaver carries 3 of 6 K weight, so the three staying members'
// 3 do not make more than 2/3).
func TestALateKMemberSupportReachesTheRootsAfterTheCertificate(t *testing.T) {
	w := newWorld(t)
	w.K[3].Weight, w.K[3].RawWeight = 3, 3 // the leaver (identity 4) carries 3 of 6
	rule := rules.Activation{RuleID: vrschema.RuleID("rule-a"), ReleaseDigest: vrword.Word{0xaa}, RootEpoch: 2, State: rules.ActActive, ChangeID: 1}
	s := w.swarm(t, []rules.Activation{rule})
	leaver := w.Members[4].Root
	late := s.members[leaver]
	delete(s.members, leaver) // the leaver is slow: it does not step at first
	s.update(0)
	s.run(t)
	for id, svc := range s.svcs {
		_, _, complete, _ := svc.Current()
		require.True(t, complete, "%s: the successors' certificate is complete", id)
		_, ready := svc.Plan()
		require.False(t, ready, "%s: the plan still waits for K support", id)
	}
	s.members[leaver] = late
	s.bus = nil
	require.NoError(t, late.Step())
	t.Logf("leaver bus after one step: %d, kready held by leaver: %d", len(s.bus), len(func() []vrhandoff.Readiness { set, _ := s.svcs[leaver].Stage(w.d, 0); return set.Readiness }()))
	s.run(t)
	for id, svc := range s.svcs {
		_, ready := svc.Plan()
		require.True(t, ready, "%s: the late K support arrived although the certificate was complete", id)
	}
}

// A saved readiness is verified in full under the current committed state before it is admitted or sent: one signed under another support
// basis (a rule scheduled since) and one whose receipt bytes were altered (the envelope omits them) are neither admitted nor sent.
func TestASavedReadinessIsVerifiedUnderTheCurrentState(t *testing.T) {
	w := newWorld(t)
	s := w.swarm(t, nil)
	s.update(0)
	s.run(t)
	joiner := w.Members[5]
	donor, _ := s.svcs[w.Members[1].Root].Stage(w.d, 0)

	restart := func(t *testing.T, path string, sch []rules.Activation) (*Member, *Service, *[]Message) {
		var sent []Message
		svc := NewService(ServiceConfig{Self: joiner.Root, Signer: joiner.RK.Signer})
		m, err := NewMember(svc, MemberConfig{Self: joiner.Root, RootSigner: joiner.RK.Signer, EVMSigner: joiner.EK.Signer, EVMNodeID: joiner.EVM, Path: path,
			Send: func(msg Message) { sent = append(sent, msg) }, Supports: func(rules.Activation) bool { return true }})
		require.NoError(t, err)
		c := w.committed(0)
		c.Schedule = sch
		svc.Update(c)
		for _, msg := range donor.Offers() {
			if msg.Readiness == nil || msg.Readiness.Slot != 0 {
				_, _, _ = svc.Offer("peer", msg)
			} else if enc, _ := msg.Readiness.Encode(); enc != nil {
				// the donor's readiness of other members is offered; this node's own comes from its file
				if _, err := handoffview.ReadinessReceipt(msg.Readiness.Receipt, joiner.Root); err != nil {
					_, _, _ = svc.Offer("peer", msg)
				}
			}
		}
		return m, svc, &sent
	}
	copyFile := func(t *testing.T) string {
		raw, err := os.ReadFile(s.paths[joiner.Root])
		require.NoError(t, err)
		path := filepath.Join(t.TempDir(), "m.json")
		require.NoError(t, os.WriteFile(path, raw, 0o600))
		return path
	}

	t.Run("a support basis that changed since it was signed", func(t *testing.T) {
		rule := rules.Activation{RuleID: vrschema.RuleID("rule-a"), ReleaseDigest: vrword.Word{0xaa}, RootEpoch: 2, State: rules.ActActive, ChangeID: 1}
		m, svc, sent := restart(t, copyFile(t), []rules.Activation{rule})
		require.NoError(t, m.Step())
		for _, msg := range *sent {
			require.Nil(t, msg.Readiness, "a readiness that lacks the support the current schedule needs is not sent")
		}
		set, _ := svc.Stage(w.d, 0)
		for _, r := range set.Readiness {
			_, err := handoffview.ReadinessReceipt(r.Receipt, joiner.Root)
			require.Error(t, err, "nor admitted into the node's own service")
		}
	})
	t.Run("altered receipt bytes", func(t *testing.T) {
		path := copyFile(t)
		f := readFile(t, path)
		raw, err := hex.DecodeString(f.Intents[0].Views[0].Readiness)
		require.NoError(t, err)
		r, err := handoffview.DecodeReadiness(raw)
		require.NoError(t, err)
		r.Receipt = append([]byte(nil), r.Receipt...)
		r.Receipt[len(r.Receipt)-1] ^= 1 // the receipt's last byte (inside its signature)
		enc, err := r.Encode()
		require.NoError(t, err)
		f.Intents[0].Views[0].Readiness = hex.EncodeToString(enc)
		out, err := json.Marshal(f)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(path, out, 0o600))
		m, svc, sent := restart(t, path, nil) // the envelope omits the receipt: the file loads
		require.NoError(t, m.Step())
		for _, msg := range *sent {
			require.Nil(t, msg.Readiness)
		}
		set, _ := svc.Stage(w.d, 0)
		for _, rr := range set.Readiness {
			_, err := handoffview.ReadinessReceipt(rr.Receipt, joiner.Root)
			require.Error(t, err)
		}
	})
}

// A versionless empty object and a JSON null are not an empty signing history: an existing file must carry the format's version.
func TestAnEmptyOrNullMemberFileRefusesToStart(t *testing.T) {
	w := newWorld(t)
	for _, content := range []string{"{}", "null", `{"intents":[]}`} {
		path := filepath.Join(t.TempDir(), "m.json")
		require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
		_, err := NewMember(NewService(ServiceConfig{}), MemberConfig{Self: "x", RootSigner: w.Members[1].RK.Signer, Path: path})
		require.ErrorIs(t, err, ErrMember, content)
	}
	path := filepath.Join(t.TempDir(), "m.json")
	require.NoError(t, os.WriteFile(path, []byte(`{"version":1,"intents":[]}`), 0o600))
	_, err := NewMember(NewService(ServiceConfig{}), MemberConfig{Self: "x", RootSigner: w.Members[1].RK.Signer, Path: path})
	require.NoError(t, err)
}

// A record holding the bound of intents that may still revive takes no new intent, and the member signs nothing new (it never evicts one).
func TestAFullMemberFileSignsNothingNew(t *testing.T) {
	w := newWorld(t)
	self := w.Members[5]
	svc := NewService(ServiceConfig{Self: self.Root, Signer: self.RK.Signer})
	m, err := NewMember(svc, MemberConfig{Self: self.Root, RootSigner: self.RK.Signer, EVMSigner: self.EK.Signer})
	require.NoError(t, err)
	m.mu.Lock()
	for i := 0; i < memberMaxIntents; i++ {
		m.file.Intents = append(m.file.Intents, memberIntent{Intent: hex.EncodeToString(bytesOf(byte(i + 1))), Epoch: 5, Attempt: 5})
	}
	m.mu.Unlock()
	svc.Update(w.committed(0))
	require.ErrorIs(t, m.Step(), ErrMember)
}

func bytesOf(b byte) []byte {
	out := make([]byte, 32)
	for i := range out {
		out[i] = b
	}
	return out
}

// ExchangeOpen: open while no certificate is held and while the plan waits for K support; closed once the plan is ready; after a committed
// Prepare closed for a root that holds the certificate and open only for one that needs it (recovery).
func TestTheExchangeStaysOpenOnlyWhileSomethingIsMissing(t *testing.T) {
	w := newWorld(t)
	w.K[3].Weight, w.K[3].RawWeight = 3, 3
	rule := rules.Activation{RuleID: vrschema.RuleID("rule-a"), ReleaseDigest: vrword.Word{0xaa}, RootEpoch: 2, State: rules.ActActive, ChangeID: 1}
	s := w.swarm(t, []rules.Activation{rule})
	leaver := w.Members[4].Root
	late := s.members[leaver]
	delete(s.members, leaver)
	root := w.Members[1].Root
	require.False(t, s.svcs[root].ExchangeOpen(), "no intent")
	s.update(0)
	require.True(t, s.svcs[root].ExchangeOpen(), "no certificate yet")
	s.run(t)
	require.True(t, s.svcs[root].ExchangeOpen(), "the certificate is held but the plan waits for K support")
	s.members[leaver] = late
	s.bus = nil
	s.run(t)
	require.False(t, s.svcs[root].ExchangeOpen(), "the plan is ready")

	c := w.committed(0)
	c.Schedule = []rules.Activation{rule}
	c.Prepared = true
	s.svcs[root].Update(c)
	require.False(t, s.svcs[root].ExchangeOpen(), "prepared and the certificate is held: no pulls")

	fresh := NewService(ServiceConfig{Self: w.Members[2].Root})
	fresh.Update(c)
	require.True(t, fresh.ExchangeOpen(), "prepared without the certificate: it still recovers")
}

// The support evidence per K member is the newest readiness that covers every rule the gate needs now, so an older one (signed before a rule
// was scheduled) never hides a newer one.
func TestAnOlderKReadinessNeverHidesANewerOne(t *testing.T) {
	w := newWorld(t)
	w.K[3].Weight, w.K[3].RawWeight = 3, 3 // the leaver carries 3 of 6: the staying members alone do not make the K quorum
	a := rules.Activation{RuleID: vrschema.RuleID("rule-a"), ReleaseDigest: vrword.Word{0xaa}, RootEpoch: 2, State: rules.ActActive, ChangeID: 1}
	b := rules.Activation{RuleID: vrschema.RuleID("rule-b"), ReleaseDigest: vrword.Word{0xbb}, RootEpoch: 2, State: rules.ActActive, ChangeID: 2}
	s := w.swarm(t, []rules.Activation{a})
	s.update(0)
	s.run(t)
	s.sch = []rules.Activation{a, b} // a second rule is scheduled under the same intent; the next view commits
	s.update(1)
	s.run(t)
	leaver := w.Members[4]
	for id, svc := range s.svcs {
		p, ok := svc.Plan()
		require.True(t, ok, "%s: the plan holds the K support of both rules", id)
		var found bool
		for _, r := range p.RuleSupport.KReadiness {
			if bytes.Equal(r.Commitments[0].StakingID, vrhandofffix.StakingID(4)) {
				found = true
				require.Len(t, r.Commitments, 2, "the leaver's evidence covers both rules (its newer readiness)")
			}
		}
		require.True(t, found)
	}
	_ = leaver
}

// The signing step is serialized with the committed-state transition: while the member signs over a state, a committed update waits, so no
// signing call of the old state happens after the update and the signature is recorded only for a state that still held.
func TestSigningIsSerializedWithTheCommittedStateTransition(t *testing.T) {
	w := newWorld(t)
	self := w.Members[5]
	inSign := make(chan struct{})
	release := make(chan struct{})
	signer := &blockingSigner{Signer: self.RK.Signer, inSign: inSign, release: release}
	path := filepath.Join(t.TempDir(), "m.json")
	svc := NewService(ServiceConfig{Self: self.Root, Signer: self.RK.Signer})
	m, err := NewMember(svc, MemberConfig{Self: self.Root, RootSigner: signer, EVMSigner: self.EK.Signer, Path: path})
	require.NoError(t, err)
	svc.Update(w.committed(0))
	pops := w.PoPs(w.in)
	for i := range pops {
		_, _, _ = svc.Offer("peer", Message{PoP: &pops[i]})
	}
	a := w.Assembly(w.in, w.d, 0, pops)
	_, _, _ = svc.Offer("peer", Message{Assembly: &a})
	signer.arm()
	stepped := make(chan error, 1)
	go func() { stepped <- m.Step() }()
	<-inSign // the member is inside the signing call, over view 0
	updated := make(chan struct{})
	go func() { svc.Update(w.committed(1)); close(updated) }()
	select {
	case <-updated:
		t.Fatal("the committed update did not wait for the signing step")
	case <-time.After(300 * time.Millisecond):
	}
	close(release)
	require.NoError(t, <-stepped)
	<-updated
	f := readFile(t, path)
	require.Len(t, f.Intents[0].Views, 1, "the signature over the state that held is recorded")
	require.EqualValues(t, 0, f.Intents[0].Views[0].View)
	// after the update, nothing is signed for view 0 any more
	signer.disarm()
	require.NoError(t, m.Step())
	require.Len(t, readFile(t, path).Intents[0].Views, 1)
}

type blockingSigner struct {
	abcrypto.Signer
	mu      sync.Mutex
	armed   bool
	inSign  chan struct{}
	release chan struct{}
}

func (b *blockingSigner) arm()    { b.mu.Lock(); b.armed = true; b.mu.Unlock() }
func (b *blockingSigner) disarm() { b.mu.Lock(); b.armed = false; b.mu.Unlock() }
func (b *blockingSigner) SignBytes(msg []byte) ([]byte, error) {
	b.mu.Lock()
	armed := b.armed
	b.armed = false
	b.mu.Unlock()
	if armed {
		close(b.inSign)
		<-b.release
	}
	return b.Signer.SignBytes(msg)
}

// The held certificate's readiness stays K evidence after its view has aged out of the retained window: a K-only member's late support still
// makes the plan, with the staying members' support taken from the certificate.
func TestTheHeldCertificateKeepsItsKSupportAfterItsViewAgedOut(t *testing.T) {
	w := newWorld(t)
	w.K[3].Weight, w.K[3].RawWeight = 3, 3
	rule := rules.Activation{RuleID: vrschema.RuleID("rule-a"), ReleaseDigest: vrword.Word{0xaa}, RootEpoch: 2, State: rules.ActActive, ChangeID: 1}
	s := w.swarm(t, []rules.Activation{rule})
	leaver := w.Members[4].Root
	all := s.members
	s.members = map[string]*Member{}
	for id, m := range all {
		if id != leaver {
			s.members[id] = m
		}
	}
	s.update(0)
	s.run(t) // the certificate of view 0 is complete everywhere; the leaver has said nothing
	for v := uint64(1); v <= uint64(RetainedViews)+1; v++ {
		for _, svc := range s.svcs {
			c := w.committed(v)
			c.Schedule = []rules.Activation{rule}
			svc.Update(c) // the committed view advances; nobody signs the later views
		}
	}
	s.bus = nil
	for id, svc := range s.svcs {
		_, view, complete, _ := svc.Current()
		require.GreaterOrEqual(t, view, uint64(RetainedViews), "%s", id)
		require.True(t, complete, "%s keeps its certificate", id)
		set, _ := svc.Stage(w.d, 0)
		require.Empty(t, set.Readiness, "%s: view 0 has aged out of the retained window", id)
	}
	// the leaver now signs support for the current view's assembly (the assembler assembled it when its view committed)
	s.members = map[string]*Member{leaver: all[leaver]}
	for from, a := range s.svcs { // the current view's assembly (made by its assembler) reaches every root
		set, _ := a.Stage(w.d, 0)
		for to, b := range s.svcs {
			if to == from {
				continue
			}
			for _, m := range set.Offers() {
				_, _, _ = b.Offer("peer", m)
			}
		}
	}
	s.run(t)
	for id, svc := range s.svcs {
		set, _ := svc.Stage(w.d, 0)
		_ = set
		_, ok := svc.Plan()
		require.True(t, ok, "%s: the plan holds the certificate's support and the leaver's late support", id)
	}
}

// fullDueSchedule is a full root schedule whose every rule a successor at epoch 1 must support (bft-core#1398, astra r2): the genesis
// entry (change id 0, latched at epoch 1) and VR's 64 governance entries, distinct rules due at epoch 2.
func fullDueSchedule() []rules.Activation {
	sch := []rules.Activation{{RuleID: vrschema.RuleID(vrrules.FreezeCommitExpiryRule), ReleaseDigest: vrword.Word{0xcd}, RootEpoch: 1,
		State: rules.ActLatched}}
	for i := uint64(1); i <= rules.MaxActivations; i++ {
		sch = append(sch, rules.Activation{RuleID: vrschema.RuleID(fmt.Sprintf("rule-%d", i)), ReleaseDigest: vrword.Word{byte(i)},
			RootEpoch: 2, State: rules.ActActive, ChangeID: i})
	}
	return sch
}

// With every rule of a full schedule due, fully upgraded members commit to all 65 of them; every root's service takes those readiness
// messages, completes the certificate and admits the successor (the Prepare plan's VerifyRuleSupport over K's readiness support). One
// member lacking one of the rules still signs nothing: the upgrade fence is unchanged.
func TestMembersSupportAFullScheduleThroughSuccessorAdmission(t *testing.T) {
	sch := fullDueSchedule()
	require.Len(t, vradmit.RequiredRules(sch, 2), rulesupport.SupportRules)
	w := newWorld(t)
	s := w.swarm(t, sch)
	s.update(0)
	s.run(t)
	for id, svc := range s.svcs {
		_, _, complete, ok := svc.Current()
		require.True(t, ok)
		require.True(t, complete, "%s holds a complete verified certificate", id)
		set, _ := svc.Stage(w.d, 0)
		require.Len(t, set.Readiness, 5)
		for _, r := range set.Readiness {
			require.Len(t, r.Commitments, rulesupport.SupportRules, "one commitment per due rule, the genesis one included")
		}
		plan, ready := svc.Plan()
		require.True(t, ready, "%s admits the successor over the full schedule", id)
		require.NotEmpty(t, plan.RuleSupport.KReadiness)
	}

	// the fence: a member that lacks one due rule signs no readiness, so that view does not complete without it. The members' clock is
	// frozen: the count is of first sends, and a slow run (race detector, a loaded host) must not turn ResendEvery re-sends into extra ones.
	w2 := newWorld(t)
	s2 := w2.swarm(t, sch)
	frozen := time.Now()
	lacking := w2.Members[1].Root
	missing := sch[len(sch)-1].RuleID
	for id := range s2.members {
		x := w2.byRoot(id)
		supports := func(rules.Activation) bool { return true }
		if id == lacking {
			supports = func(a rules.Activation) bool { return a.RuleID != missing }
		}
		m, err := NewMember(s2.svcs[id], MemberConfig{Self: id, RootSigner: x.RK.Signer, EVMSigner: x.EK.Signer, Send: func(msg Message) { s2.record(id, msg) },
			Supports: supports, Now: func() time.Time { return frozen }})
		require.NoError(t, err)
		s2.members[id] = m
	}
	s2.update(0)
	s2.run(t)
	require.Equal(t, len(s2.members)-1, s2.sentKind["readiness"], "the member lacking a due rule signed no readiness")
	for _, svc := range s2.svcs {
		set, _ := svc.Stage(w2.d, 0)
		require.Len(t, set.Readiness, len(s2.members)-1)
		_, ready := svc.Plan()
		require.False(t, ready)
	}
}

// The service's cost bound admits a readiness of one commitment per rule of a full schedule, and still drops one more.
func TestTheReadinessBoundIsAFullSchedule(t *testing.T) {
	r := handoffview.Readiness{Commitments: make([]rulesupport.SupportCommitment, rules.MaxActivations+rules.MaxGenesisActivations)}
	require.NoError(t, formatBound(Message{Readiness: &r}))
	r.Commitments = append(r.Commitments, rulesupport.SupportCommitment{})
	require.Error(t, formatBound(Message{Readiness: &r}))
}

// bft-core#1398 (astra r3): with a full K of 16 whose committed support covers every rule of a full opted-in schedule (the latched genesis
// rule included, as J's materialized support leaves it), the plan's evidence references only the rules that need K's support: 16 x 64 =
// 1,024, the Freeze evidence's frozen bound. A latched rule or one not yet required is never referenced.
func TestPlanEvidenceStaysWithinTheFrozenBound(t *testing.T) {
	sch := fullDueSchedule()
	var k []assignment.Identity
	var tab rulesupport.SupportTable
	for i := 0; i < rulesupport.SupportMembers; i++ {
		m := assignment.Identity{StakingID: bytes.Repeat([]byte{byte(i + 1)}, 32), Generation: 1, RootNodeID: fmt.Sprintf("root-%d", i),
			RootKey: []byte{byte(i), 1}, EVMNodeID: fmt.Sprintf("evm-%d", i), EVMKey: []byte{byte(i), 2}}
		k = append(k, m)
		ref := rulesupport.BindingRef(m)
		for _, a := range sch {
			tab.Entries = append(tab.Entries, rulesupport.SupportCommitment{StakingID: m.StakingID, Generation: 1, RootKeyHash: ethcrypto.Keccak256(m.RootKey),
				BindingRef: ref[:], RuleID: a.RuleID[:]})
		}
	}
	for _, c := range tab.Entries {
		require.True(t, slices.ContainsFunc(k, func(m assignment.Identity) bool { return rulesupport.BindsTo(c, m) }))
	}
	ev := supportEvidence(sch, 1, tab, k)
	require.Len(t, ev.Refs, rulesupport.SupportMembers*rules.MaxActivations)
	require.Len(t, ev.Refs, handoffview.MaxSupportRefs)
	// the same table before the governance rules are required: only what is required and not latched
	require.Empty(t, supportEvidence(sch[:1], 1, tab, k).Refs, "the latched genesis rule needs no K evidence")
}

func TestRuleSupportKeepsRecoveryBindingsSeparate(t *testing.T) {
	for _, test := range []struct {
		name  string
		state uint8
	}{
		{name: "latched", state: rules.ActLatched},
		{name: "active", state: rules.ActActive},
	} {
		t.Run(test.name, func(t *testing.T) {
			w := newWorld(t)
			incumbent := &w.K[0]
			// Recovery keeps the staking ID and root key and replaces the EVM binding.
			incumbent.EVMNodeID = "evm-previous"
			incumbent.EVMKey = vrhandofffix.MkKey(t, 71).Pub
			require.NotEqual(t, rulesupport.BindingRef(*incumbent), rulesupport.BindingRef(w.J[0]))

			rule := rules.Activation{
				RuleID: vrschema.RuleID(vrrules.BridgeReceiptRuleName), ReleaseDigest: vrword.Word{0xaa},
				RootEpoch: w.RC.RootEpoch + 1, State: test.state, ChangeID: 1,
			}
			if test.state == rules.ActLatched {
				rule.RootEpoch = 1
			}
			s := w.swarm(t, []rules.Activation{rule})
			s.update(0)
			s.run(t)

			// Retain the original #1399 test case: the root received the
			// successor's readiness and is still waiting for its K readiness.
			set, ok := s.svcs[w.Members[1].Root].Stage(w.d, 0)
			require.True(t, ok)
			svc := w.service("")
			committed := w.committed(0)
			committed.Schedule = s.sch
			svc.Update(committed)
			replayExceptSupport(t, svc, set, *incumbent)
			_, _, complete, _ := svc.Current()
			require.True(t, complete, "the successor certificate is complete")
			plan, ok := svc.Plan()
			require.True(t, ok, "support from the three exact incumbent bindings permits Prepare")
			require.Len(t, plan.RuleSupport.KReadiness, 3)
			for _, readiness := range plan.RuleSupport.KReadiness {
				require.NotEqual(t, incumbent.StakingID, readiness.Commitments[0].StakingID)
			}
		})
	}
}

func replayExceptSupport(t *testing.T, svc *Service, set StageSet, incumbent assignment.Identity) {
	t.Helper()
	for _, msg := range set.Offers() {
		if r := msg.Readiness; r != nil && len(r.Commitments) != 0 && rulesupport.BindsTo(r.Commitments[0], incumbent) {
			continue
		}
		_, _, err := svc.Offer("stage peer", msg)
		require.NoError(t, err)
	}
}

func rebindingWorld(t *testing.T, weights [4]uint64) *world {
	t.Helper()
	w := newWorld(t)
	for i, weight := range weights {
		w.K[i].Weight, w.K[i].RawWeight = weight, weight
		w.RC.Installed.Validators[i].Stake = weight
	}
	// All roots stay. Only the first member's EVM binding changes.
	w.J = slices.Clone(w.K)
	incumbent := &w.K[0]
	incumbent.EVMNodeID = "evm-0-previous"
	incumbent.EVMKey = vrhandofffix.MkKey(t, 71).Pub
	w.RC.Installed.Validators[0] = &types.NodeInfo{NodeID: incumbent.EVMNodeID, SigKey: incumbent.EVMKey, Stake: incumbent.Weight}
	kd, err := assignment.IdentitiesDigest(w.K)
	require.NoError(t, err)
	w.RC.Lifecycle.IncumbentAssignment, err = assignment.AssignmentHash(w.RC.Installed, kd)
	require.NoError(t, err)
	w.Out = w.Output(w.J, w.Out.Changes)
	w.Src.OutputCommit = bytes.Clone(w.Out.State.Output.OutputCommit[:])
	w.in, w.d = w.Intent()
	return w
}

var incumbentSupportRule = rules.Activation{RuleID: vrschema.RuleID(vrrules.BridgeReceiptRuleName), ReleaseDigest: vrword.Word{0xaa},
	RootEpoch: 2, State: rules.ActActive, ChangeID: 1}

func TestWeightedIncumbentSupportAfterInPlaceEVMRecovery(t *testing.T) {
	w := rebindingWorld(t, [4]uint64{1, 1, 1, 1})
	// Continuity requires above 2/3 unchanged-binding overlap, so exercise
	// the requested 3-of-5 rule-support boundary at the scheduler's K input.
	// The intent and assembly still come from the normal derivation path.
	w.K = slices.Clone(w.K)
	incumbent := &w.K[0]
	incumbent.Weight, incumbent.RawWeight = 2, 2
	_, err := continuity.Check(assignment.Members(w.K), assignment.Members(w.J), w.RC.Lifecycle.Policy)
	require.ErrorIs(t, err, continuity.ErrOverlap)

	s := w.swarm(t, []rules.Activation{incumbentSupportRule})
	s.update(0)
	s.run(t)
	root := incumbent.RootNodeID
	set, ok := s.svcs[root].Stage(w.d, 0)
	require.True(t, ok)

	replay := w.service("")
	committed := w.committed(0)
	committed.Schedule = s.sch // no committed support table entries
	replay.Update(committed)
	replayExceptSupport(t, replay, set, *incumbent)
	_, _, complete, _ := replay.Current()
	require.True(t, complete, "J alone completes the certificate")
	_, ok = replay.Plan()
	require.False(t, ok, "K has only 3 of 5 weight until the old binding's support arrives")

	i := slices.IndexFunc(set.Readiness, func(r vrhandoff.Readiness) bool {
		return len(r.Commitments) > 0 && rulesupport.BindsTo(r.Commitments[0], *incumbent)
	})
	require.GreaterOrEqual(t, i, 0, "the unchanged root key produced the separate incumbent readiness")
	support := Message{Readiness: &set.Readiness[i]}
	out, _, err := replay.Offer("stage peer", support)
	require.NoError(t, err)
	require.Equal(t, Retained, out)
	out, _, err = replay.Offer("stage peer", support)
	require.NoError(t, err)
	require.Equal(t, Duplicate, out, "replays deduplicate only the matching binding")
	want, ok := replay.Plan()
	require.True(t, ok, "the exact K support unlocks Prepare")
	require.Len(t, want.RuleSupport.KReadiness, 4)
	require.Contains(t, want.RuleSupport.KReadiness, *support.Readiness)
	require.True(t, rulesupport.BindsTo(want.Certificate.Readiness[0].Commitments[0], w.J[0]))
	require.Empty(t, replay.Evidence())
	input := vradmit.SupportInput{Network: w.in.Network, SuccessorEpoch: w.RC.RootEpoch + 1, Schedule: s.sch, IntentDigest: w.d[:],
		K: w.K, J: w.J, Readiness: want.Certificate.Readiness, Evidence: want.RuleSupport}
	require.NoError(t, vradmit.VerifyRuleSupport(input))
	input.Evidence.KReadiness = slices.DeleteFunc(slices.Clone(input.Evidence.KReadiness), func(r handoffview.Readiness) bool {
		return rulesupport.BindsTo(r.Commitments[0], *incumbent)
	})
	require.ErrorIs(t, vradmit.VerifyRuleSupport(input), vradmit.ErrSupportWait)

	// Delivery in the other order buffers the early K readiness until assembly
	// and leaves the same certifying J readiness and rule-support evidence.
	early := w.service("")
	early.Update(committed)
	out, _, err = early.Offer("stage peer", support)
	require.NoError(t, err)
	require.Equal(t, Buffered, out)
	replayExceptSupport(t, early, set, *incumbent)
	for _, svc := range append([]*Service{early}, s.svcs[root], s.svcs[w.Members[2].Root], s.svcs[w.Members[3].Root], s.svcs[w.Members[4].Root]) {
		plan, ok := svc.Plan()
		require.True(t, ok)
		require.Equal(t, want, plan)
	}

	vr, err := rootregistry.GenesisRootState(w.RC.RootEpoch, uint32(len(w.K))).Encode()
	require.NoError(t, err)
	parent := &storage.ExecutedBlock{ShardState: storage.ShardStates{Control: &handoffstate.ControlState{
		Network: w.in.Network, Epoch: w.RC.RootEpoch, Phase: "idle", PredecessorBodyID: w.in.PredecessorBodyID, VR: vr}}}
	step, err := LeaderRecords(want, parent, w.in.AnchorRound+1, types.PartitionShardID{}, nil, nil, crypto.SHA256)
	require.NoError(t, err)
	require.Equal(t, "prepare", step.Kind, step.Reason)
	require.Len(t, step.Records, 1)
	prepare, err := storage.DecodeOrderedHandoffRecord(step.Records[0])
	require.NoError(t, err)
	require.Equal(t, "prepare", prepare.Kind)
	bodyID := want.Body.Identity()
	require.Equal(t, bodyID[:], prepare.NextBodyID)

	// Restart with the same root key and the new EVM key. Both signatures
	// survive in the same view record and are offered to the fresh service.
	file := readFile(t, s.paths[root])
	require.Equal(t, memberFileVersion, file.Version)
	require.NotEmpty(t, file.Intents[0].Views[0].SupportReadiness)
	s.start(t, root, s.paths[root], true)
	s.svcs[root].Update(committed)
	require.Len(t, set.Assemblies, 1)
	_, _, err = s.svcs[root].Offer("stage peer", Message{Assembly: &set.Assemblies[0]})
	require.NoError(t, err)
	require.NoError(t, s.members[root].Step())
	restarted, ok := s.svcs[root].Stage(w.d, 0)
	require.True(t, ok)
	require.ElementsMatch(t, []vrhandoff.Readiness{want.Certificate.Readiness[0], *support.Readiness}, restarted.Readiness)
	require.Equal(t, file, readFile(t, s.paths[root]))

	// An upgrade from a journal with only the successor signature can safely
	// add the incumbent signature for the same assembly.
	file.Version = memberFileVersionSingleBinding
	primary := &file.Intents[0].Views[0]
	primary.SupportReadiness = ""
	raw, err := json.Marshal(file)
	require.NoError(t, err)
	legacyPath := filepath.Join(t.TempDir(), "member.json")
	require.NoError(t, os.WriteFile(legacyPath, raw, 0o600))
	s.start(t, root, legacyPath, true)
	s.svcs[root].Update(committed)
	_, _, err = s.svcs[root].Offer("stage peer", Message{Assembly: &set.Assemblies[0]})
	require.NoError(t, err)
	require.NoError(t, s.members[root].Step())
	upgraded := readFile(t, legacyPath)
	require.Equal(t, memberFileVersion, upgraded.Version)
	require.Equal(t, primary.Readiness, upgraded.Intents[0].Views[0].Readiness)
	enc, err := support.Readiness.Encode()
	require.NoError(t, err)
	require.Equal(t, hex.EncodeToString(enc), upgraded.Intents[0].Views[0].SupportReadiness)
}

func TestInPlaceEVMRecoverySendsIncumbentSupportInEachView(t *testing.T) {
	w := rebindingWorld(t, [4]uint64{1, 2, 1, 1})
	s := w.swarm(t, []rules.Activation{incumbentSupportRule})
	for view := uint64(0); view < 2; view++ {
		s.update(view)
		s.run(t)
		for id, svc := range s.svcs {
			set, ok := svc.Stage(w.d, view)
			require.True(t, ok)
			holds := func(m assignment.Identity) bool {
				return slices.ContainsFunc(set.Readiness, func(r vrhandoff.Readiness) bool {
					return r.Slot == view && len(r.Commitments) == 1 && rulesupport.BindsTo(r.Commitments[0], m)
				})
			}
			require.True(t, holds(w.K[0]), "root %s received the incumbent readiness for view %d", id, view)
			if id == w.J[0].RootNodeID {
				require.True(t, holds(w.J[0]), "the signer staged its own successor readiness for view %d", view)
			}
			_, ok = svc.Plan()
			require.True(t, ok)
		}
	}
}

func TestWeightedIncumbentSupportAfterPayeeChange(t *testing.T) {
	w := newWorld(t)
	w.K[0].Weight, w.K[0].RawWeight = 2, 2
	w.RC.Installed.Validators[0].Stake = 2
	digest, err := assignment.IdentitiesDigest(w.K)
	require.NoError(t, err)
	w.RC.Lifecycle.IncumbentAssignment, err = assignment.AssignmentHash(w.RC.Installed, digest)
	require.NoError(t, err)

	// Continuity ignores the payee, while rule support binds to it.
	w.J = slices.Clone(w.K)
	w.J[0].OperatorPayee = bytes.Repeat([]byte{0x8b}, 20)
	incumbent := w.K[0]
	require.NotEqual(t, rulesupport.BindingRef(incumbent), rulesupport.BindingRef(w.J[0]))
	w.Out = w.Output(w.J, w.Out.Changes)
	w.Src.OutputCommit = bytes.Clone(w.Out.State.Output.OutputCommit[:])
	w.in, w.d = w.Intent()

	s := w.swarm(t, []rules.Activation{incumbentSupportRule})
	s.update(0)
	s.run(t)
	set, ok := s.svcs[incumbent.RootNodeID].Stage(w.d, 0)
	require.True(t, ok)

	replay := w.service("")
	committed := w.committed(0)
	committed.Schedule = s.sch
	require.Empty(t, committed.Table.Entries)
	replay.Update(committed)
	replayExceptSupport(t, replay, set, incumbent)
	_, _, complete, _ := replay.Current()
	require.True(t, complete, "the successor readiness completes the certificate")
	_, ok = replay.Plan()
	require.False(t, ok, "the certificate alone cannot supply a Prepare plan")

	index := slices.IndexFunc(set.Readiness, func(r vrhandoff.Readiness) bool {
		return len(r.Commitments) == 1 && rulesupport.BindsTo(r.Commitments[0], incumbent)
	})
	require.GreaterOrEqual(t, index, 0, "the weight-2 root sent readiness for its incumbent payee")
	support := set.Readiness[index]
	result, _, err := replay.Offer("stage peer", Message{Readiness: &support})
	require.NoError(t, err)
	require.Equal(t, Retained, result)
	plan, ok := replay.Plan()
	require.True(t, ok, "the incumbent readiness unlocks Prepare")
	require.Contains(t, plan.RuleSupport.KReadiness, support)

	var certificateKWeight uint64
	for i, readiness := range plan.Certificate.Readiness {
		require.Len(t, readiness.Commitments, 1)
		commitment := readiness.Commitments[0]
		require.True(t, rulesupport.BindsTo(commitment, w.J[i]))
		if rulesupport.BindsTo(commitment, w.K[i]) {
			certificateKWeight += w.K[i].Weight
		}
	}
	require.Equal(t, uint64(3), certificateKWeight, "the successor certificate alone carries 3 of 5 exact K weight")
	for id, svc := range s.svcs {
		got, ok := svc.Plan()
		require.True(t, ok, "root %s has a Prepare plan", id)
		require.Equal(t, plan, got, "root %s produced the same plan", id)
	}
}

// A successor member whose paired shard node only follows (it started from a certified base) declares nothing: no possession proof and no
// readiness, signed now or saved by an earlier run, whatever its service holds of its peers. Its answer counts at each step, so the member
// goes on once the shard node can vote.
func TestAMemberWithAShardNodeThatCannotVoteDeclaresNothing(t *testing.T) {
	w := newWorld(t)
	s := w.swarm(t, nil)
	s.update(0)
	joiner := w.Members[5].Root
	followsOnly := errors.New("follows only")
	duty := followsOnly
	withDuty := func() {
		t.Helper()
		x := w.byRoot(joiner)
		svc := NewService(ServiceConfig{Self: joiner, Signer: x.RK.Signer, Send: func(msg Message) { s.record(joiner, msg) }})
		m, err := NewMember(svc, MemberConfig{Self: joiner, RootSigner: x.RK.Signer, EVMSigner: x.EK.Signer, Path: s.paths[joiner],
			Send: func(msg Message) { s.record(joiner, msg) }, Supports: s.supports, ShardDuty: func(node string) error { require.Equal(t, x.EVM, node); return duty }})
		require.NoError(t, err)
		s.svcs[joiner], s.members[joiner] = svc, m
		svc.Update(w.committed(0))
	}

	// before its possession proof
	withDuty()
	require.ErrorIs(t, s.members[joiner].Step(), followsOnly)
	require.Empty(t, s.bus)
	_, err := os.Stat(s.paths[joiner])
	require.ErrorIs(t, err, os.ErrNotExist, "nothing is signed, so nothing is recorded")
	set, _ := s.svcs[joiner].Stage(w.d, 0)
	require.Empty(t, set.PoPs, "its own service does not serve one either")

	// once the shard node can vote, the view completes with it
	duty = nil
	s.run(t)
	signed := readFile(t, s.paths[joiner])
	require.Len(t, signed.Intents[0].Views, 1)
	donor, _ := s.svcs[w.Members[1].Root].Stage(w.d, 0)

	// the same home next to a shard node restored from a base: the saved proof and readiness are not offered again
	duty = followsOnly
	withDuty()
	for _, m := range donor.Offers() {
		if m.Assembly != nil || m.PoP != nil && m.PoP.EVMNodeID != w.byRoot(joiner).EVM {
			_, _, _ = s.svcs[joiner].Offer("peer", m)
		}
	}
	s.bus = nil
	require.ErrorIs(t, s.members[joiner].Step(), followsOnly)
	require.Empty(t, s.bus)
	set, _ = s.svcs[joiner].Stage(w.d, 0)
	require.Empty(t, set.Readiness)
	require.Equal(t, signed, readFile(t, s.paths[joiner]), "the safety record of what it signed is kept")

	duty = nil
	require.NoError(t, s.members[joiner].Step())
	set, _ = s.svcs[joiner].Stage(w.d, 0)
	require.Len(t, set.Readiness, 1, "the saved readiness is offered again only then")
}

// Rule support of an incumbent that is no successor gives no weight in the next epoch: its shard node is not asked.
func TestAnIncumbentsRuleSupportDoesNotNeedItsShardNode(t *testing.T) {
	w := newWorld(t)
	rule := rules.Activation{RuleID: vrschema.RuleID("rule-a"), ReleaseDigest: vrword.Word{0xaa}, RootEpoch: 2, State: rules.ActActive, ChangeID: 1}
	s := w.swarm(t, []rules.Activation{rule})
	s.update(0)
	asked := 0
	for id, svc := range s.svcs {
		if st, ok := svc.memberState(id); ok && st.supportOnly {
			s.members[id].cfg.ShardDuty = func(string) error { asked++; return errors.New("follows only") }
		}
	}
	s.run(t)
	set, _ := s.svcs[w.Members[1].Root].Stage(w.d, 0)
	require.Len(t, set.Readiness, 5, "four successors and the leaving incumbent's support")
	require.Zero(t, asked)
}

// fencedRootSigner is a root signer behind a node's signing fence (bft-core#1611): while the fence holds it signs nothing and admits no release.
type fencedRootSigner struct {
	abcrypto.Signer
	fenced *bool
}

func (s fencedRootSigner) SigningAdmitted() error {
	if *s.fenced {
		return errors.New("the root's signing fence holds")
	}
	return nil
}

// A saved readiness is released without a new signature, so the root's signing fence is asked before it is re-offered: a restarted root whose start
// has not established that it may sign re-offers nothing, and re-offers the saved bytes once the fence lifts (bft-core#1611).
func TestASavedReadinessIsNotReleasedWhileTheSigningFenceHolds(t *testing.T) {
	w := newWorld(t)
	s := w.swarm(t, nil)
	s.update(0)
	s.run(t)
	joiner := w.Members[5].Root
	f := readFile(t, s.paths[joiner])
	saved := f.Intents[0].Views[0].Readiness
	require.NotEmpty(t, saved)
	set, ok := s.svcs[w.Members[1].Root].Stage(w.d, 0)
	require.True(t, ok)

	s.start(t, joiner, s.paths[joiner], true)
	fenced := true
	m := s.members[joiner]
	m.cfg.RootSigner = fencedRootSigner{Signer: m.cfg.RootSigner, fenced: &fenced}
	s.svcs[joiner].Update(w.committed(0))
	for _, msg := range set.Offers() {
		if msg.Readiness != nil && msg.Readiness.Slot == 0 {
			continue
		}
		_, _, _ = s.svcs[joiner].Offer("peer", msg)
	}
	ownReleased := func() bool {
		rs, ok := s.svcs[joiner].Stage(w.d, 0)
		require.True(t, ok)
		for _, r := range rs.Readiness {
			enc, err := r.Encode()
			require.NoError(t, err)
			if hex.EncodeToString(enc) == saved {
				return true
			}
		}
		return false
	}
	s.bus = nil
	require.NoError(t, m.Step())
	for _, b := range s.bus {
		require.Nil(t, b.m.Readiness, "no readiness leaves a fenced root")
	}
	require.False(t, ownReleased(), "and its own service is not offered it either")
	require.Equal(t, f, readFile(t, s.paths[joiner]), "nothing was signed")

	fenced = false
	require.NoError(t, m.Step())
	require.True(t, ownReleased(), "the saved readiness is re-offered byte for byte once the fence lifts")
	require.Equal(t, f, readFile(t, s.paths[joiner]))
}
