package cmd

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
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
