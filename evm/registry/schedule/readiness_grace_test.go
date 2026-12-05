package vrschedule

import (
	"bytes"
	"crypto/sha256"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	"github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/core/epoch/rules"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	handoffview "github.com/unicitynetwork/bft-core/core/handoff/view"
	"github.com/unicitynetwork/bft-core/core/quorumweight"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-core/evm/registry/handoff"
	"github.com/unicitynetwork/bft-go-base/types"
)

func (w *world) readinessRoster(_ q3format.BodyV3, _ q3format.ReceiptContext, _ []byte) (*q3format.ReadinessRoster, error) {
	shard := q3format.ReadinessShard{ID: types.PartitionShardID{PartitionID: 8}, Policy: quorumweight.PolicyUnit}
	for _, m := range w.J {
		shard.Bindings = append(shard.Bindings, q3format.ReadinessBinding{
			RootID: m.RootNodeID, Validator: &types.NodeInfo{NodeID: m.EVMNodeID, SigKey: m.EVMKey, Stake: 1},
		})
	}
	return &q3format.ReadinessRoster{Shards: []q3format.ReadinessShard{shard}}, nil
}

func TestCommittedPrepareCertificateReplacesLocalCollectionOnEveryRoot(t *testing.T) {
	w := newWorld(t)
	assembly := w.Assembly(w.in, w.d, 0, w.PoPs(w.in))
	body, err := vrhandoff.DeriveBody(w.in, w.RC.RootEpoch, sha256.Sum256(assembly.Candidate), w.BC)
	require.NoError(t, err)
	rs := w.readiness(assembly)
	delete(rs, w.J[0].RootNodeID)
	cert, err := vrhandoff.CertificateSubset(assembly, w.J, rs, body.Identity())
	require.NoError(t, err)
	committed := w.committed(0)
	committed.Prepared, committed.PreparedBody = true, body.Identity()
	committed.PreparedStage = &CertifiedStage{Certificate: cert}
	for _, root := range w.ids {
		t.Run(root, func(t *testing.T) {
			s := NewService(ServiceConfig{Self: root, ProjectReadiness: w.readinessRoster})
			s.Update(w.committed(0))
			// A collector restored from another local selection in the same
			// view must follow the committed certificate's body.
			s.mu.Lock()
			local := s.cur.viewOf(0)
			local.assembly = &vrhandoff.Assembly{IntentDigest: w.d[:], Candidate: []byte("previous local collection")}
			local.assemblyAt = []byte("previous assembly evidence")
			local.readiness[w.J[0].RootNodeID] = vrhandoff.Readiness{}
			s.mu.Unlock()
			s.Update(committed)
			plan, ok := s.Prepared()
			require.True(t, ok)
			require.Equal(t, cert, plan.Certificate)
			require.Len(t, s.Evidence(), 1)
			p, err := PrepareRecord(plan, &handoffstate.ControlState{Network: w.in.Network, Epoch: w.RC.RootEpoch}, 10)
			require.NoError(t, err)
			freeze, err := FreezeRecord(plan, &handoffstate.ControlState{Phase: "prepared", RecordBytes: p,
				FrozenParent: bytes.Repeat([]byte{9}, 32), PredecessorBodyID: plan.Predecessor}, 11, []byte{1})
			require.NoError(t, err)
			record, err := storage.DecodeOrderedHandoffRecord(freeze[0])
			require.NoError(t, err)
			require.Equal(t, committed.PreparedBody[:], record.NextBodyID)
			evidence, err := handoffview.DecodeFreezeV5(freeze[1])
			require.NoError(t, err)
			want, err := cert.Encode()
			require.NoError(t, err)
			got, err := evidence.Certificate.Encode()
			require.NoError(t, err)
			require.Equal(t, want, got)
		})
	}
}

func TestAUsableLaterQuorumCanReplaceOneStillWaitingForKSupport(t *testing.T) {
	w := newWorld(t)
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
	s := NewService(ServiceConfig{Self: "x", ProjectReadiness: w.readinessRoster, now: func() time.Time { return clock }})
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
	w := newWorld(t)
	require.Len(t, w.J, 4)
	clock := time.Now()
	start := clock
	s := NewService(ServiceConfig{Self: "x", ProjectReadiness: w.readinessRoster, now: func() time.Time { return clock }})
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

	fresh := NewService(ServiceConfig{Self: "x", ProjectReadiness: w.readinessRoster, now: func() time.Time { return clock }})
	fresh.Update(w.committed(RetainedViews))
	invalid := *stage.Certified
	invalid.Certificate.Readiness = invalid.Certificate.Readiness[:2]
	require.ErrorIs(t, fresh.AdmitStageCertificate(invalid), q3format.ErrReadinessQuorum)
	_, _, held, _ := fresh.Current()
	require.False(t, held, "the submitted certificate is checked as a whole")
	require.NoError(t, fresh.AdmitStageCertificate(*stage.Certified))
	_, ok = fresh.Plan()
	require.False(t, ok, "a restarted collector begins a new local grace")

	committed := w.committed(RetainedViews)
	committed.Prepared = true
	committed.PreparedBody = [32]byte(stage.Certified.Certificate.Readiness[0].BodyID)
	fresh.Update(committed)
	prepared, ok := fresh.Prepared()
	require.True(t, ok, "processing a committed Prepare does not consult the local clock")
	require.Equal(t, stage.Certified.Certificate.Readiness, prepared.Certificate.Readiness)

	clock = start.Add(handoffview.TestnetReadinessGrace)
	p, ok := s.Plan()
	require.True(t, ok, "a view change must not restart grace")
	require.EqualValues(t, 0, p.Certificate.Assembly.Slot)
	require.Len(t, p.Certificate.Readiness, 3)
}

func TestQuorumGraceProposesWithTheFullSetBeforeTheDeadline(t *testing.T) {
	w := newWorld(t)
	require.Len(t, w.J, 4)
	clock := time.Now()
	s := NewService(ServiceConfig{Self: "x", ProjectReadiness: w.readinessRoster, now: func() time.Time { return clock }})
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
