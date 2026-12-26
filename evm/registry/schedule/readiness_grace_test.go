package vrschedule

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	"github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/core/epoch/rules"
	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	rulesupport "github.com/unicitynetwork/bft-core/core/epoch/rules/support"
	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	handoffview "github.com/unicitynetwork/bft-core/core/handoff/view"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-core/evm/registry/admit"
	"github.com/unicitynetwork/bft-core/evm/registry/handoff"
	"github.com/unicitynetwork/bft-core/evm/registry/state"
	"github.com/unicitynetwork/bft-core/internal/testutils/vrhandofffix"
)

func newQuorumWorld(t *testing.T) *world {
	w := newWorld(t)
	w.BC.Config = q3format.Q3ConfigDerived(w.BC.Config.Network, w.BC.Config.Genesis)
	return w
}

func quorumRoster(body q3format.BodyV3, ctx q3format.ReceiptContext, preimage []byte) (*q3format.ReadinessRoster, error) {
	return q3format.ProjectHandoffReadiness(body.Config, body, ctx, preimage)
}

// Once a handoff is ordered, a root keeps the certificate of the ordered body only, and one that has none takes it from another root.
func TestAnOrderedHandoffKeepsOnlyItsOwnCertificate(t *testing.T) {
	w := newQuorumWorld(t)
	a := w.Assembly(w.in, w.d, 0, w.PoPs(w.in))
	s := NewService(ServiceConfig{Self: "x", ProjectReadiness: quorumRoster})
	s.Update(w.committed(0))
	_, _, err := s.Offer(w.assembler(0), Message{Assembly: &a})
	require.NoError(t, err)
	for _, r := range w.readiness(a) {
		_, _, err := s.Offer("", Message{Readiness: &r})
		require.NoError(t, err)
	}
	certified, ok := s.Certified()
	require.True(t, ok)
	stage, ok := s.Stage(w.d, 0)
	require.True(t, ok)
	require.NotNil(t, stage.Certified)

	other := w.committed(0)
	other.Ordered, other.OrderedBody = true, [32]byte{7}
	s.Update(other)
	_, _, held, _ := s.Current()
	require.False(t, held, "a certificate of another body")
	require.ErrorContains(t, s.AdmitStageCertificate(*stage.Certified), "", "and none is taken")
	_, _, held, _ = s.Current()
	require.False(t, held)

	ordered := w.committed(0)
	ordered.Ordered, ordered.OrderedBody = true, certified.Body.Identity()
	late := NewService(ServiceConfig{Self: "y", ProjectReadiness: quorumRoster})
	late.Update(ordered)
	require.True(t, late.ExchangeOpen(), "it asks the other roots")
	require.NoError(t, late.AdmitStageCertificate(*stage.Certified))
	_, _, held, _ = late.Current()
	require.True(t, held)
	require.False(t, late.ExchangeOpen())
	for _, root := range []*Service{s, late} {
		_, ok = root.Plan()
		require.False(t, ok, "nothing more is ordered")
		_, ok = root.Certified()
		require.False(t, ok, "and no proof is fetched")
	}
}

// With one silent member of the new committee, the support of an outgoing root completes the evidence for a scheduled rule. Without it the block is
// refused.
func TestAHandoffCarriesTheSupportOfAnOutgoingRoot(t *testing.T) {
	f := newRegistryExecutorFixtureOf(t, nil, q3format.Q3ConfigDerived)
	rule := rules.Activation{RuleID: vrword.Word{1}, ReleaseDigest: vrword.Word{2}, RootEpoch: 2, State: rules.ActActive, ChangeID: 1}
	f.store, f.parent = f.Fixture.Executor(f.world.Root(), func(b *storage.ExecutedBlock, _ []byte) {
		state, err := rootregistry.DecodeRootState(b.ShardState.Control.VR)
		require.NoError(t, err)
		state.Schedule = []rules.Activation{rule}
		b.ShardState.Control.VR, err = state.Encode()
		require.NoError(t, err)
	})
	services := f.Services(f.pins, f.store)
	services.Registry.Intents = f.intents
	f.store.SetPosServices(services)
	d := f.derive(t, f.parent)
	f.BC = d.Body
	keys, ids := f.Incumbents()
	w := &world{Fixture: f.Fixture, in: d.Intent, d: d.Digest, ids: ids}
	a := w.Assembly(w.in, w.d, 0, w.PoPs(w.in))
	body, err := vrhandoff.DeriveBody(w.in, d.RootEpoch, sha256.Sum256(a.Candidate), w.BC)
	require.NoError(t, err)
	_, tb, err := vrhandoff.TrustBase(w.in, d.RootEpoch)
	require.NoError(t, err)
	commitment := func(m assignment.Identity) rulesupport.SupportCommitment {
		c, err := vrhandoff.SignCommitment(w.in.Network, m, rule.RuleID, rule.ReleaseDigest, w.ByStaking(m.StakingID).RK.Signer)
		require.NoError(t, err)
		return c
	}
	readiness := make(map[string]handoffview.Readiness)
	for i, m := range w.J {
		// Select two incumbent bindings and the joiner. An outgoing K
		// member's standalone commitment is the third vote for the rule.
		if i == 2 {
			continue
		}
		r, err := vrhandoff.SignReadiness(w.in, a, body, m.RootNodeID, tb, []rulesupport.SupportCommitment{commitment(m)}, w.ByStaking(m.StakingID).RK.Signer)
		require.NoError(t, err)
		readiness[m.RootNodeID] = r
	}
	cert, err := vrhandoff.CertificateSubset(a, w.J, readiness, body.Identity())
	require.NoError(t, err)
	plan, err := verifyPlan(d, keys, 0, cert, quorumRoster)
	require.NoError(t, err)
	var outgoing assignment.Identity
	for _, k := range w.K {
		if _, ok := rulesupport.MemberByID(w.J, k.StakingID); !ok {
			outgoing = k
			break
		}
	}
	require.NotEmpty(t, outgoing.StakingID)
	witness, _, err := vrstate.BuildOutputWitness(t.Context(), f.world, f.pins, f.R)
	require.NoError(t, err)
	step, err := LeaderRecords(plan, f.parent, vrhandofffix.Child(f.parent, 0, nil).Qc, 11, f.shard, func([32]byte, [32]byte) ([]byte, error) { return witness, nil }, crypto.SHA256)
	require.NoError(t, err)
	require.ErrorIs(t, f.store.TrialExecute(vrhandofffix.Child(f.parent, 1_010, step.Records), nil), vradmit.ErrSupportWait)
	plan.RuleSupport.Fresh = []rulesupport.SupportCommitment{commitment(outgoing)}
	step.Records[1], err = plan.companion(witness)
	require.NoError(t, err)
	require.Equal(t, "committed", f.add(t, vrhandofffix.Child(f.parent, 1_010, step.Records)).ShardState.Control.Phase)
}

func TestAUsableLaterQuorumCanReplaceOneStillWaitingForKSupport(t *testing.T) {
	w := newQuorumWorld(t)
	inK := func(stakingID []byte) bool {
		for _, member := range w.K {
			if bytes.Equal(member.StakingID, stakingID) {
				return true
			}
		}
		return false
	}
	var staying, joining []string
	for _, m := range w.J {
		if inK(m.StakingID) {
			staying = append(staying, m.RootNodeID)
		} else {
			joining = append(joining, m.RootNodeID)
		}
	}
	require.Len(t, staying, 3)
	require.Len(t, joining, 1)
	start := time.Now()
	clock := start
	s := NewService(ServiceConfig{Self: "x", ProjectReadiness: quorumRoster, now: func() time.Time { return clock }})
	rule := rules.Activation{RuleID: vrword.Word{1}, ReleaseDigest: vrword.Word{2}, RootEpoch: w.RC.RootEpoch + 1, State: rules.ActActive, ChangeID: 1}
	offer := func(view uint64, rootIDs ...string) {
		t.Helper()
		c := w.committed(view)
		c.Schedule = []rules.Activation{rule}
		s.Update(c)
		a := w.Assembly(w.in, w.d, view, w.PoPs(w.in))
		o, _, err := s.Offer(w.assembler(view), Message{Assembly: &a})
		require.NoError(t, err)
		require.Equal(t, Retained, o)
		b, err := vrhandoff.DeriveBody(w.in, w.RC.RootEpoch, sha256.Sum256(a.Candidate), w.BC)
		require.NoError(t, err)
		_, tb, err := vrhandoff.TrustBase(w.in, w.RC.RootEpoch)
		require.NoError(t, err)
		for _, id := range rootIDs {
			for _, m := range w.J {
				if m.RootNodeID != id {
					continue
				}
				signer := w.ByStaking(m.StakingID).RK.Signer
				c, err := vrhandoff.SignCommitment(w.in.Network, m, rule.RuleID, rule.ReleaseDigest, signer)
				require.NoError(t, err)
				r, err := vrhandoff.SignReadiness(w.in, a, b, id, tb, []vrhandoff.SupportCommitment{c}, signer)
				require.NoError(t, err)
				o, _, err := s.Offer(id, Message{Readiness: &r})
				require.NoError(t, err)
				require.Equal(t, Retained, o)
			}
		}
	}
	offer(0, staying[0], staying[1], joining[0])
	_, _, held, _ := s.Current()
	require.True(t, held, "there is a readiness quorum")
	clock = start.Add(handoffview.TestnetReadinessGrace)
	_, ok := s.Plan()
	require.False(t, ok, "the first certificate has inadequate K support")
	offer(1, staying...)
	p, ok := s.Plan()
	require.True(t, ok, "a later valid quorum over the same body can use the elapsed grace")
	require.EqualValues(t, 1, p.Certificate.Assembly.Slot)
	require.Len(t, p.Certificate.Readiness, 3)
}

func TestQuorumGraceSurvivesAViewChangeAndKeepsTheExactCertificate(t *testing.T) {
	w := newQuorumWorld(t)
	require.Len(t, w.J, 4)
	clock := time.Now()
	start := clock
	s := NewService(ServiceConfig{Self: "x", ProjectReadiness: quorumRoster, now: func() time.Time { return clock }})
	s.Update(w.committed(0))
	a := w.Assembly(w.in, w.d, 0, w.PoPs(w.in))
	_, _, err := s.Offer(w.assembler(0), Message{Assembly: &a})
	require.NoError(t, err)
	rs := w.readiness(a)
	for i, m := range w.J[:3] {
		r := rs[m.RootNodeID]
		o, _, err := s.Offer(m.RootNodeID, Message{Readiness: &r})
		require.NoError(t, err)
		require.Equal(t, Retained, o)
		_, _, held, _ := s.Current()
		require.Equal(t, i == 2, held)
	}
	_, ok := s.Plan()
	require.False(t, ok)
	require.True(t, s.ExchangeOpen())

	clock = start.Add(9 * time.Second)
	s.Update(w.committed(RetainedViews))
	_, ok = s.Plan()
	require.False(t, ok)
	stage, ok := s.Stage(w.d, RetainedViews)
	require.True(t, ok)
	require.Empty(t, stage.Assemblies)
	require.Empty(t, stage.Readiness)
	require.NotNil(t, stage.Certified)
	require.Len(t, stage.Certified.Certificate.Readiness, 3)
	wire, err := encodeStage(stage)
	require.NoError(t, err)
	stage, err = decodeStage(wire)
	require.NoError(t, err)

	fresh := NewService(ServiceConfig{Self: "x", ProjectReadiness: quorumRoster, now: func() time.Time { return clock }})
	fresh.Update(w.committed(RetainedViews))
	invalid := *stage.Certified
	invalid.Certificate.Readiness = invalid.Certificate.Readiness[:2]
	require.ErrorIs(t, fresh.AdmitStageCertificate(invalid), q3format.ErrReadinessQuorum)
	_, _, held, _ := fresh.Current()
	require.False(t, held, "the submitted certificate is checked as a whole")
	require.NoError(t, fresh.AdmitStageCertificate(*stage.Certified))
	_, ok = fresh.Plan()
	require.False(t, ok, "a restarted collector begins a new local grace")

	certified, ok := fresh.Certified()
	require.True(t, ok, "the proof is fetched during the grace")
	require.Equal(t, stage.Certified.Certificate.Readiness, certified.Certificate.Readiness)

	clock = start.Add(handoffview.TestnetReadinessGrace)
	p, ok := s.Plan()
	require.True(t, ok, "a view change must not restart grace")
	require.EqualValues(t, 0, p.Certificate.Assembly.Slot)
	require.Len(t, p.Certificate.Readiness, 3)
}

func TestQuorumGraceProposesWithTheFullSetBeforeTheDeadline(t *testing.T) {
	w := newQuorumWorld(t)
	require.Len(t, w.J, 4)
	clock := time.Now()
	s := NewService(ServiceConfig{Self: "x", ProjectReadiness: quorumRoster, now: func() time.Time { return clock }})
	s.Update(w.committed(0))
	a := w.Assembly(w.in, w.d, 0, w.PoPs(w.in))
	_, _, err := s.Offer(w.assembler(0), Message{Assembly: &a})
	require.NoError(t, err)
	rs := w.readiness(a)
	for _, m := range w.J[:3] {
		r := rs[m.RootNodeID]
		_, _, err := s.Offer(m.RootNodeID, Message{Readiness: &r})
		require.NoError(t, err)
	}
	_, ok := s.Plan()
	require.False(t, ok)
	clock = clock.Add(time.Second)
	r := rs[w.J[3].RootNodeID]
	_, _, err = s.Offer(w.J[3].RootNodeID, Message{Readiness: &r})
	require.NoError(t, err)
	p, ok := s.Plan()
	require.True(t, ok)
	require.Len(t, p.Certificate.Readiness, 4)
}

func TestUnknownSupportVerdictKeepsTheHeldQuorumAndItsGrace(t *testing.T) {
	w := newQuorumWorld(t)
	start := time.Now()
	clock := start
	s := NewService(ServiceConfig{Self: "x", ProjectReadiness: quorumRoster, now: func() time.Time { return clock }})
	s.Update(w.committed(0))
	a := w.Assembly(w.in, w.d, 0, w.PoPs(w.in))
	body, err := vrhandoff.DeriveBody(w.in, w.RC.RootEpoch, sha256.Sum256(a.Candidate), w.BC)
	require.NoError(t, err)
	readiness := w.readiness(a)
	delete(readiness, w.J[0].RootNodeID)
	cert, err := vrhandoff.CertificateSubset(a, w.J, readiness, body.Identity())
	require.NoError(t, err)
	require.NoError(t, s.AdmitStageCertificate(CertifiedStage{Certificate: cert}))
	clock = start.Add(9 * time.Second)
	s.Update(w.committed(1))
	_, ok := s.Plan()
	require.False(t, ok)

	s.mu.Lock()
	st := s.cur
	// A retained support update invalidates the verdict before the unlocked refresh.
	st.supportVer++
	incoming := *st.iret
	incoming.Certificate.Assembly.Slot = 1
	incoming.Certificate.Assembly.Candidate = []byte("another eligible candidate")
	keepIncoming := s.preferCertificateLocked(st, incoming, true)
	s.mu.Unlock()
	require.False(t, keepIncoming, "an equal-sized quorum cannot replace a held quorum whose verdict is unknown")
	s.refreshLeaderPlan()
	clock = start.Add(handoffview.TestnetReadinessGrace)
	plan, ok := s.Plan()
	require.True(t, ok)
	require.Equal(t, cert, plan.Certificate)
}
