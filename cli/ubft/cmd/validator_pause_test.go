package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"

	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	"github.com/unicitynetwork/bft-core/evm/registry/client"
	"github.com/unicitynetwork/bft-core/evm/registry/client/vrfake"
)

func pausedMetrics(t *testing.T, e *validatorExporter) map[string]float64 {
	t.Helper()
	reg := prometheus.NewRegistry()
	reg.MustRegister(e)
	families, err := reg.Gather()
	require.NoError(t, err)
	out := map[string]float64{}
	for _, f := range families {
		if f.GetName() != "unicity_vr_elections_paused_in_a_row" && f.GetName() != "unicity_vr_last_unpaused_election_age_seconds" {
			continue
		}
		for _, m := range f.GetMetric() {
			name := f.GetName()
			for _, l := range m.GetLabel() {
				name += " " + l.GetName() + "=" + l.GetValue()
			}
			out[name] = m.GetGauge().GetValue()
		}
	}
	return out
}

func TestPauseMetrics(t *testing.T) {
	quality := &vrclient.QualityOverview{Profile: 2, Now: vrclient.QualityClock{UCTime: 1000}}
	e := &validatorExporter{log: slog.Default(), rep: &validatorStatusReport{Quality: quality,
		ElectionsPaused: &vrclient.PauseRun{Elections: 3, Complete: true, LastUnpaused: &vrclient.QualityClock{UCTime: 400}}}}
	require.Equal(t, map[string]float64{
		"unicity_vr_elections_paused_in_a_row history=complete profile=production": 3,
		"unicity_vr_last_unpaused_election_age_seconds":                            600,
	}, pausedMetrics(t, e))

	// an unknown history is a lower bound and no age, never zero
	e.rep.ElectionsPaused = &vrclient.PauseRun{Elections: 1}
	require.Equal(t, map[string]float64{"unicity_vr_elections_paused_in_a_row history=partial profile=production": 1}, pausedMetrics(t, e))

	// not read: no series
	e.rep.ElectionsPaused = nil
	require.Empty(t, pausedMetrics(t, e))
}

func TestPauseLine(t *testing.T) {
	assessment := &vrclient.QualityAssessmentStatus{Mode: "Hold", EvaluatedSeats: 4, Samples: 31, CollectorWeight: 4}
	r := &validatorStatusReport{
		Quality:         &vrclient.QualityOverview{LastAssessment: assessment, Seats: []vrclient.QualityStatusSeat{{Weight: 2}, {Weight: 2}, {Weight: 2}, {Weight: 2}}},
		ElectionsPaused: &vrclient.PauseRun{Elections: 2, Complete: true, Since: &vrclient.QualityClock{Progress: 700, UCTime: 86400}, Turns: 8},
	}
	require.Equal(t, "committee changes PAUSED since UC time 1970-01-02T00:00:00Z, progress 700, 2 election(s) in a row: not enough observations (31 of 32 vote samples). Joins, exits, removals and weight raises wait until an election does not pause.", r.pauseLine())

	assessment.Samples = 32
	require.Contains(t, r.pauseLine(), "not enough observations (vote collectors with enough samples hold 4 of 8 votes)")
	assessment.CollectorWeight = 5
	require.Contains(t, r.pauseLine(), "the validators judged healthy hold no more than half of the votes")

	r.ElectionsPaused.Complete = false
	require.Contains(t, r.pauseLine(), "progress 700 or earlier (older elections unknown), at least 2 election(s) in a row")

	r.ElectionsPaused = &vrclient.PauseRun{Complete: true}
	require.Empty(t, r.pauseLine())
}

// TestValidatorStatusReportsPausedElections runs status and the exporter's poll on a governed registry whose last election paused.
func TestValidatorStatusReportsPausedElections(t *testing.T) {
	f := newRecoverFixture(t)
	u := vrword.U64
	call := func(sig string) string { h := vrword.Keccak([]byte(sig)); return hexutil.Encode(h[:4]) }
	policy := make([]vrword.Word, vrclient.QualityPolicyWords)
	policy[0], policy[3], policy[4] = u(1), u(1), u(8)
	policy[10], policy[11], policy[12], policy[13] = u(30), u(60), u(30), u(60)
	rawPolicy := vrword.Encode(policy...)
	domain := vrword.Keccak([]byte("unicity.vr.policy.v1"))
	digest := vrword.Keccak(domain[:], rawPolicy)
	assignment := u(91)
	status := []vrword.Word{u(0), u(1), u(1), u(1), assignment, u(0), u(0), u(30), u(600), u(0), u(0), u(0), u(0), u(30), u(60), u(30), u(60), u(30), u(60), u(1), digest}
	seats := []vrword.Word{u(1), u(1), u(0), assignment, u(160), u(0)}
	offer := make([]vrword.Word, 17)
	offer[0], offer[1] = u(1), u(f.id)
	offerCall := call("qualityOffer(uint64)") + hexutil.Encode(vrword.Encode(u(f.id)))[2:]
	set := func(attempt uint64) {
		f.chain.With(func(c *vrfake.Chain) {
			c.QualityViews = map[string][]byte{
				call("qualityStatus()"):     vrword.Encode(status...),
				call("qualityPolicy()"):     rawPolicy,
				call("qualityAssignment()"): vrword.Encode(seats...),
				call("lastAssessment()"):    vrfake.Assessment(attempt, 20+attempt, 100*attempt, 0, 3, 5),
				offerCall:                   vrword.Encode(offer...),
			}
			c.NoLogs = true
		})
	}

	set(1)
	args := []string{"status", "--id", fmt.Sprint(f.id), "--no-keys", "--sample", "0", "--quality-profile", "1"}
	out, err := runValidator(t, f.home, args...)
	require.NoError(t, err, out)
	require.Contains(t, out, "committee changes PAUSED since UC time 1970-01-01T00:01:40Z, progress 21, 1 election(s) in a row: not enough observations (3 of 40 vote samples).")
	out, err = runValidator(t, f.home, append(args, "--json")...)
	require.NoError(t, err, out)
	var report validatorStatusReport
	require.NoError(t, json.Unmarshal([]byte(out[strings.Index(out, "{"):]), &report))
	require.NotNil(t, report.ElectionsPaused)
	require.EqualValues(t, 1, report.ElectionsPaused.Elections)
	require.True(t, report.ElectionsPaused.Complete)

	// the exporter keeps counting from its earlier answer, without the election's logs
	e := &validatorExporter{log: slog.Default(), flags: &validatorStatusFlags{validatorFlags: validatorFlags{baseFlags: &baseFlags{}, Config: filepath.Join(f.home, validatorConfigFile), ID: f.id}, QualityProfile: 1, NoKeys: true}}
	e.poll(context.Background())
	require.Equal(t, map[string]float64{"unicity_vr_elections_paused_in_a_row history=complete profile=testnet": 1}, pausedMetrics(t, e))
	set(2)
	e.poll(context.Background())
	require.Equal(t, map[string]float64{"unicity_vr_elections_paused_in_a_row history=complete profile=testnet": 2}, pausedMetrics(t, e))
}
