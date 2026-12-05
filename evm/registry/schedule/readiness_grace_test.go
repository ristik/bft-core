package vrschedule

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/epoch/format"
	handoffview "github.com/unicitynetwork/bft-core/core/handoff/view"
	"github.com/unicitynetwork/bft-core/core/quorumweight"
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
