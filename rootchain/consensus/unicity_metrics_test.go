package consensus

import (
	"bytes"
	"log/slog"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/monitoring"
)

// TestRoundEndedCountsMissedVotes: a member that ends rounds without a vote counts them by kind, logs root.vote.missed on the third in a row,
// and a vote resets the run; a follower counts nothing.
func TestRoundEndedCountsMissedVotes(t *testing.T) {
	var buf bytes.Buffer
	x := &ConsensusManager{log: slog.New(slog.NewTextHandler(&buf, nil))}
	reg := prometheus.NewRegistry()
	x.votesMissed = monitoring.New(reg).CounterVec("unicity_root_votes_missed_total", "x", "reason")
	x.roundEnded(5, false, false) // not a member: nothing
	require.Zero(t, counted(x))

	member := func() { x.memberOverride = func() bool { return true } }
	member()
	x.roundEnded(5, false, false)
	x.roundEnded(6, false, true)
	require.Equal(t, 1.0, got(t, x, "no_vote"))
	require.Equal(t, 1.0, got(t, x, "timeout_only"))
	require.NotContains(t, buf.String(), "event=root.vote.missed")
	x.roundEnded(7, false, false)
	require.Contains(t, buf.String(), "event=root.vote.missed")
	x.roundEnded(8, true, false)
	require.Zero(t, x.missedRun)
}

func counted(x *ConsensusManager) int {
	ch := make(chan prometheus.Metric, 8)
	go func() { x.votesMissed.Collect(ch); close(ch) }()
	n := 0
	for range ch {
		n++
	}
	return n
}

func got(t *testing.T, x *ConsensusManager, reason string) float64 {
	var m dto.Metric
	require.NoError(t, x.votesMissed.WithLabelValues(reason).Write(&m))
	return m.GetCounter().GetValue()
}

func TestRoundTimeoutCountsOncePerRound(t *testing.T) {
	x := &ConsensusManager{}
	x.roundTimeout = monitoring.New(prometheus.NewRegistry()).Counter("unicity_root_round_timeouts_total", "x")
	read := func() float64 {
		var m dto.Metric
		require.NoError(t, x.roundTimeout.Write(&m))
		return m.GetCounter().GetValue()
	}
	x.noteRoundTimeout(7)
	x.noteRoundTimeout(7) // the re-broadcast timer for the same round
	require.Equal(t, 1.0, read())
	x.noteRoundTimeout(8)
	require.Equal(t, 2.0, read())
}

func TestHandoffRefusalMetricsStartAtZeroAndUseFollowerStatus(t *testing.T) {
	x := newPlanFixture(t).cm
	x.memberOverride = func() bool { return false }
	reg := prometheus.NewRegistry()
	x.mon = monitoring.New(reg)
	x.initUnicityMetrics()
	gather := func() (map[[2]string]float64, float64) {
		families, err := reg.Gather()
		require.NoError(t, err)
		counts := map[[2]string]float64{}
		var open float64
		for _, f := range families {
			switch f.GetName() {
			case "unicity_root_handoff_refused_total":
				for _, m := range f.Metric {
					labels := map[string]string{}
					for _, l := range m.Label {
						labels[l.GetName()] = l.GetValue()
					}
					counts[[2]string{labels["kind"], labels["class"]}] = m.GetCounter().GetValue()
				}
			case "unicity_root_handoff_refused_open":
				open = f.Metric[0].GetGauge().GetValue()
			}
		}
		return counts, open
	}
	counts, open := gather()
	require.Len(t, counts, 9)
	for _, kind := range []string{"prepare", "freeze", "commit", "abort"} {
		for _, class := range []string{handoffRefusedDeterministic, handoffRefusedLocal} {
			label := [2]string{kind, class}
			require.Contains(t, counts, label)
			require.Zero(t, counts[label])
		}
	}
	unknown := [2]string{"unknown", handoffRefusedLocal}
	require.Contains(t, counts, unknown)
	require.Zero(t, counts[unknown])
	require.Zero(t, open)
	x.noteHandoffRefusedMetric("unknown", handoffRefusedLocal)
	epoch, attempt, ok := x.blockStore().CommittedHandoffPosition()
	require.True(t, ok)
	require.True(t, x.refused.add(refusalKey(5, epoch, nil, attempt, nil, "freeze"), HandoffRefused{Epoch: epoch, Attempt: attempt}))
	require.True(t, x.refused.add(refusalKey(5, epoch+1, nil, attempt, nil, "freeze"), HandoffRefused{Epoch: epoch + 1, Attempt: attempt}))
	counts, open = gather()
	require.Equal(t, 1.0, counts[unknown])
	require.Equal(t, 1.0, open)
}
