package cmd

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootevidence"
	evidencefixture "github.com/unicitynetwork/bft-core/internal/testutils/evidence"
	"github.com/unicitynetwork/bft-core/monitoring"
)

func TestRootObservationBacklogMetric(t *testing.T) {
	db, err := storage.NewBoltStorage(filepath.Join(t.TempDir(), "root.db"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	registry := prometheus.NewRegistry()
	registerRootObservationMonitoring(monitoring.New(registry), db)
	age := func() float64 {
		families, err := registry.Gather()
		require.NoError(t, err)
		require.Len(t, families, 1)
		require.Equal(t, "unicity_root_observation_backlog_age_seconds", families[0].GetName())
		return families[0].Metric[0].GetGauge().GetValue()
	}
	require.Zero(t, age())

	now := time.Now()
	old := storage.ObservationInput{RootEpoch: 1, RootRound: 8, RootUCTime: uint64(now.Add(-10 * time.Minute).Unix())}
	newer := storage.ObservationInput{RootEpoch: 1, RootRound: 9, RootUCTime: uint64(now.Add(-time.Minute).Unix())}
	block := &storage.ExecutedBlock{BlockData: &rctypes.BlockData{Version: 3, Epoch: 1, Round: 9,
		Payload: &rctypes.Payload{Version: 3}}, CommitQc: &rctypes.QuorumCert{}}
	require.NoError(t, db.CommitBlock(block, nil, nil, []storage.ObservationInput{old, newer}))
	require.InDelta(t, time.Since(time.Unix(int64(old.RootUCTime), 0)).Seconds(), age(), 1)
	require.NoError(t, db.AckObservation(old.ID(), [32]byte{}))
	require.InDelta(t, time.Since(time.Unix(int64(newer.RootUCTime), 0)).Seconds(), age(), 1)
	require.NoError(t, db.AckObservation(newer.ID(), [32]byte{}))
	require.Zero(t, age())
}

func TestShardJournalHeadroomMetric(t *testing.T) {
	registry := prometheus.NewRegistry()
	reads := 0
	registerJournalMonitoring(monitoring.New(registry), 256, 512, 64<<20,
		func() (int, int, int64, error) {
			reads++
			return 192, 256, 8 << 20, nil
		})
	families, err := registry.Gather()
	require.NoError(t, err)
	require.Equal(t, 1, reads, "all three limits report one committed journal view")
	require.Len(t, families, 1)
	require.Equal(t, "unicity_shard_journal_headroom_ratio", families[0].GetName())
	values := make(map[string]float64)
	for _, metric := range families[0].Metric {
		require.Len(t, metric.Label, 1)
		require.Equal(t, "resource", metric.Label[0].GetName())
		values[metric.Label[0].GetValue()] = metric.GetGauge().GetValue()
	}
	require.Equal(t, map[string]float64{"candidates": 0.25, "observations": 0.5, "bytes": 0.875}, values)
}

func TestRootEvidenceJournalMonitoring(t *testing.T) {
	flags := rootNodeRunCmd(&baseFlags{}).Flags()
	budget, err := flags.GetUint64("evidence-journal-budget-bytes")
	require.NoError(t, err)
	require.Equal(t, uint64(32)<<30, budget)
	path, err := flags.GetString("evidence-journal")
	require.NoError(t, err)
	require.Empty(t, path, "the release cap leaves the observer opt-in")
	require.NoError(t, flags.Parse([]string{"--evidence-journal-budget-bytes", "1073741824"}))
	budget, err = flags.GetUint64("evidence-journal-budget-bytes")
	require.NoError(t, err)
	require.Equal(t, uint64(1)<<30, budget)

	fixture := evidencefixture.New(t)
	require.NoError(t, fixture.Store.ActivateSigning(2, fixture.Config))
	first := fixture.Observe(t, "1", 2, 12, true, 1)
	next := fixture.Observe(t, "1", 2, 13, true, 2)
	conflict := fixture.Observe(t, "1", 2, 12, true, 2)
	probe := evidencefixture.NewJournal(t, 0)
	require.Equal(t, uint64(32)<<30, probe.Budget())
	_, err = probe.Record(first)
	require.NoError(t, err)
	_, err = probe.Record(conflict)
	require.NoError(t, err)
	cap, err := probe.Used()
	require.NoError(t, err)
	require.Positive(t, cap)
	journal := evidencefixture.NewJournal(t, cap)
	_, err = journal.Record(first)
	require.NoError(t, err)
	_, err = journal.Record(conflict)
	require.NoError(t, err)
	_, err = journal.Record(next)
	require.ErrorIs(t, err, rootevidence.ErrBudget)

	registry := prometheus.NewRegistry()
	registerRootEvidenceMonitoring(monitoring.New(registry), rootevidence.NewObserver(journal, fixture.Store, nil, 0))
	families, err := registry.Gather()
	require.NoError(t, err)
	values := make(map[string]float64, len(families))
	for _, family := range families {
		sample := family.Metric[0]
		values[family.GetName()] = sample.GetGauge().GetValue() + sample.GetCounter().GetValue()
	}
	require.Equal(t, map[string]float64{
		"unicity_root_evidence_store_failures_total":          0,
		"unicity_root_evidence_dropped_rounds_total":          0,
		"unicity_root_evidence_pair_bytes":                    0,
		"unicity_root_evidence_oldest_round":                  0,
		"unicity_root_evidence_span_rounds":                   0,
		"unicity_root_evidence_conflicts_total":               1,
		"unicity_root_evidence_journal_bytes":                 float64(cap),
		"unicity_root_evidence_journal_budget_bytes":          float64(cap),
		"unicity_root_evidence_journal_budget_refusals_total": 1,
	}, values)
}
