package consensus

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-go-base/types"

	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/monitoring"
)

func counterValue(t *testing.T, c prometheus.Metric) float64 {
	t.Helper()
	var m dto.Metric
	require.NoError(t, c.Write(&m))
	return m.GetCounter().GetValue() + m.GetGauge().GetValue()
}

func TestRequestMisses(t *testing.T) {
	var out bytes.Buffer
	reg := prometheus.NewRegistry()
	x := &ConsensusManager{log: slog.New(slog.NewTextHandler(&out, nil)), mon: monitoring.New(reg)}
	x.requestMissCnt = x.mon.CounterVec("misses", "x", "partition", "shard", "reason")
	x.requestMissBytes = x.mon.GaugeVec("bytes", "x", "partition", "shard")

	rounds := map[types.PartitionID]uint64{1: 10, 2: 20}
	certified := func(id types.PartitionID, _ types.ShardID) (uint64, bool) {
		r, ok := rounds[id]
		return r, ok
	}
	now := time.Now()
	turn := func(proposed, leftOut []*drctypes.IRChangeReq) {
		now = now.Add(5 * time.Second)
		x.noteRequests(now, certified, proposed, leftOut)
	}
	reqs := func(r ...*irChange) (reqs []*drctypes.IRChangeReq) {
		for _, c := range r {
			reqs = append(reqs, c.Req)
		}
		return reqs
	}
	count := func(id, reason string) float64 {
		return counterValue(t, x.requestMissCnt.WithLabelValues(id, "", reason))
	}
	sizes := func() (n int) {
		families, err := reg.Gather()
		require.NoError(t, err)
		for _, f := range families {
			if f.GetName() == "bytes" {
				n = len(f.Metric)
			}
		}
		return n
	}
	warnings := func() int { return strings.Count(out.String(), "event=root.request.missed") }
	large, small := sizedRequest(1, 300_000), sizedRequest(2, 1000)

	// proposed and certified: no miss
	for range 5 {
		turn(reqs(large, small), nil)
		rounds[1]++
		rounds[2]++
	}
	require.Zero(t, count("1", missNotCertified))
	require.Zero(t, warnings())

	turn(reqs(large, small), nil)
	rounds[2]++
	turn(reqs(small), reqs(large)) // the proposed one was not certified, and now it is left out
	require.Equal(t, 1.0, count("1", missNotCertified))
	require.Equal(t, 1.0, count("1", missLeftOut))
	require.Zero(t, warnings(), "two misses")
	require.Equal(t, 1, sizes())
	require.Greater(t, counterValue(t, x.requestMissBytes.WithLabelValues("1", "")), 300_000.0)

	// a timeout is no request of the shard, and its certificate no new round
	timeout := &drctypes.IRChangeReq{Partition: 1, CertReason: drctypes.T2Timeout}
	turn([]*drctypes.IRChangeReq{timeout}, reqs(large))
	require.Equal(t, 1, warnings())
	require.Contains(t, out.String(), "shard.partition=1")
	require.Contains(t, out.String(), "leftOut=2 proposedNotCertified=1 otherShards=0")
	for range 6 {
		turn(nil, reqs(large))
	}
	require.Equal(t, 1, warnings(), "within a minute")
	for range 6 {
		turn(nil, reqs(large))
	}
	require.Equal(t, 2, warnings(), "after a minute")

	rounds[1]++
	rounds[2]++
	turn(nil, nil)
	require.Empty(t, x.requestMisses.shards)
	require.Zero(t, sizes())

	turn(nil, reqs(sizedRequest(3, 10))) // a shard this root does not hold
	require.Empty(t, x.requestMisses.shards)

	turn(nil, reqs(small))
	delete(rounds, 2) // and one it no longer holds
	turn(nil, nil)
	require.Empty(t, x.requestMisses.shards)

	turn(nil, reqs(large))
	x.resetRequestMisses()
	require.Empty(t, x.requestMisses.shards)
	require.Zero(t, sizes())
}
