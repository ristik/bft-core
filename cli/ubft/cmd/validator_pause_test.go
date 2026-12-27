package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	ethcommon "github.com/ethereum/go-ethereum/common"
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
		Quality:         &vrclient.QualityOverview{Turns: 8, LastAssessment: assessment, Seats: []vrclient.QualityStatusSeat{{Weight: 2}, {Weight: 2}, {Weight: 2}, {Weight: 2}}},
		ElectionsPaused: &vrclient.PauseRun{Elections: 2, Complete: true, Since: &vrclient.QualityClock{Progress: 700, UCTime: 86400}},
	}
	require.Equal(t, "committee changes PAUSED since UC time 1970-01-02T00:00:00Z, progress 700, 2 election(s) in a row: not enough observations (31 of 32 vote samples). Joins, exits, removals and weight raises wait until an election does not pause.", r.pauseLine())

	assessment.Samples = 32
	require.Contains(t, r.pauseLine(), "not enough observations (vote collectors with enough samples hold 4 of 8 votes)")
	assessment.CollectorWeight = 5
	require.Contains(t, r.pauseLine(), "the validators judged healthy hold no more than half of the votes, and no single small group of vote collectors explains it")
	assessment.Historical = true // the votes of that committee aren't known, so a lack of collector samples can't be ruled out
	require.Contains(t, r.pauseLine(), "hold no more than half of the votes. Joins")
	assessment.Historical = false

	r.ElectionsPaused.Complete = false
	require.Contains(t, r.pauseLine(), "progress 700 or earlier (older elections unknown), at least 2 election(s) in a row")

	r.ElectionsPaused = &vrclient.PauseRun{Complete: true}
	require.Empty(t, r.pauseLine())
}

// The status names the members an election counted although they missed votes. The mask counts seats, the text gives identities.
func TestStatusShowsCountedMembers(t *testing.T) {
	a := &vrclient.QualityAssessmentStatus{Mode: "Routine", CountedMembers: 0b1011}
	r := &validatorStatusReport{Quality: &vrclient.QualityOverview{LastAssessment: a, Seats: []vrclient.QualityStatusSeat{{ID: 2}, {ID: 3}, {ID: 7}, {ID: 9}}}}
	text := func() string {
		var out strings.Builder
		r.text(&out)
		return out.String()
	}
	require.Contains(t, text(), "counted members 2, 3, 9: ")
	a.Historical = true // assessed for an earlier committee, whose identities the status doesn't read
	require.Contains(t, text(), "counted members at seats 0, 1, 3 of that committee: ")
	a.CountedMembers = 0
	require.NotContains(t, text(), "counted members")
}

func TestStatusShowsElectionMarks(t *testing.T) {
	offer := &vrclient.QualityOfferStatus{ID: 2, Generation: 1, ExitPending: true, ExitWaited: true, SilentMarked: true}
	r := &validatorStatusReport{Quality: &vrclient.QualityOverview{IdentityOffer: offer}}
	var out strings.Builder
	r.text(&out)
	require.Contains(t, out.String(), "marked dead at this member’s last complete election measurement")
	require.Contains(t, out.String(), "exit wait complete. Eligible without a replacement in Routine")
	require.Contains(t, out.String(), "Scheduled removals and exclusions take priority")
}

var pauseElectionAddress = ethcommon.HexToAddress("0xe1ec")

// pausedFixture is a governed registry; set makes attempt its latest election, which paused. The endpoint serves no logs.
func pausedFixture(t *testing.T) (*recoverFixture, func(attempt uint64)) {
	t.Helper()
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
			c.NoLogs, c.Election = true, pauseElectionAddress
		})
	}
	return f, set
}

// TestValidatorStatusReportsPausedElections runs status and the exporter's poll on a governed registry whose last election paused.
func TestValidatorStatusReportsPausedElections(t *testing.T) {
	f, set := pausedFixture(t)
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

// slowElection serves chain, but holds every log query until release, and fails the custody's election() while refuse is set.
type slowElection struct {
	url     string
	release chan struct{}
	queries atomic.Int32
	refuse  atomic.Bool
}

func newSlowElection(t *testing.T, chainURL string) *slowElection {
	t.Helper()
	s := &slowElection{release: make(chan struct{})}
	lookup := vrword.Keccak([]byte("election()"))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			return
		}
		if bytes.Contains(body, []byte("eth_getLogs")) {
			s.queries.Add(1)
			select {
			case <-s.release:
			case <-r.Context().Done():
				return
			}
		}
		if s.refuse.Load() && bytes.Contains(body, []byte(hexutil.Encode(lookup[:4]))) {
			http.Error(w, "busy", http.StatusServiceUnavailable)
			return
		}
		res, err := http.Post(chainURL, "application/json", bytes.NewReader(body)) // #nosec G107 -- the test's own endpoint
		if err != nil {
			return
		}
		defer res.Body.Close()
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.Copy(w, res.Body)
	}))
	t.Cleanup(srv.Close)
	s.url = srv.URL
	return s
}

// TestPauseSearchDoesNotDelayTheExporter: the search of the past runs apart from the poll, once.
func TestPauseSearchDoesNotDelayTheExporter(t *testing.T) {
	f, set := pausedFixture(t)
	set(3)
	v, _ := loadHome(t, f.home)
	slow := newSlowElection(t, v.cfg.RPC)
	config := filepath.Join(f.home, validatorConfigFile)
	raw, err := os.ReadFile(config)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(config, bytes.ReplaceAll(raw, []byte(v.cfg.RPC), []byte(slow.url)), 0o600))

	e := &validatorExporter{log: slog.Default(), flags: &validatorStatusFlags{validatorFlags: validatorFlags{baseFlags: &baseFlags{}, Config: config, ID: f.id}, QualityProfile: 1, NoKeys: true}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	lowerBound := map[string]float64{"unicity_vr_elections_paused_in_a_row history=partial profile=testnet": 1}
	poll := func() {
		started := time.Now()
		e.poll(ctx)
		require.Less(t, time.Since(started), 10*time.Second)
		require.Equal(t, []float64{1}, gather(t, e)["unicity_vr_up"])
		require.Contains(t, gather(t, e), "unicity_vr_committee_size")
	}
	searching := func() bool {
		e.mu.Lock()
		defer e.mu.Unlock()
		return e.pauseSearched
	}

	// a search that cannot read the election's address leaves the lower bound, and a later poll starts it again
	e.pauseSearched = true // hold the first search back: this one is run by hand
	poll()
	slow.refuse.Store(true)
	e.search(ctx, 100, *e.paused)
	require.False(t, searching())
	require.Equal(t, lowerBound, pausedMetrics(t, e))
	slow.refuse.Store(false)

	// the log query hangs: polls go on, and ask for nothing again
	poll()
	require.Eventually(t, func() bool { return slow.queries.Load() == 1 }, 5*time.Second, 10*time.Millisecond)
	poll()
	require.Equal(t, lowerBound, pausedMetrics(t, e))
	require.EqualValues(t, 1, slow.queries.Load())

	// it answers: attempt 2 reserved a committee, so the pause is this one election
	f.chain.With(func(c *vrfake.Chain) {
		opened := ethcommon.Hash(vrword.Keccak([]byte("ElectionOpened(bytes32,uint64,bytes32,bytes32,bytes32)")))
		c.NoLogs = false
		c.Logs = append(c.Logs, map[string]any{"address": pauseElectionAddress, "topics": []ethcommon.Hash{opened, {}},
			"data": hexutil.Bytes(vrword.Encode(vrword.U64(2))), "blockNumber": hexutil.Uint64(50)})
	})
	close(slow.release)
	require.Eventually(t, func() bool {
		return pausedMetrics(t, e)["unicity_vr_elections_paused_in_a_row history=complete profile=testnet"] == 1
	}, 5*time.Second, 10*time.Millisecond)
	poll()
	require.EqualValues(t, 1, slow.queries.Load())
}

// TestPauseSearchBoundsTheAnswers: a log answer over the response limit ends the search, which leaves the lower bound and the rest of the
// metrics as they are.
func TestPauseSearchBoundsTheAnswers(t *testing.T) {
	f, set := pausedFixture(t)
	set(3)
	e := &validatorExporter{log: slog.Default(), pauseSearched: true, // the searches are run by hand
		flags: &validatorStatusFlags{validatorFlags: validatorFlags{baseFlags: &baseFlags{}, Config: filepath.Join(f.home, validatorConfigFile), ID: f.id}, QualityProfile: 1, NoKeys: true}}
	ctx := context.Background()
	e.poll(ctx)
	// attempt 2 reserved a committee: a search that reads this log completes the run
	answer := func(padding int) {
		f.chain.With(func(c *vrfake.Chain) {
			opened := ethcommon.Hash(vrword.Keccak([]byte("ElectionOpened(bytes32,uint64,bytes32,bytes32,bytes32)")))
			c.NoLogs = false
			c.ExtraLogs = []map[string]any{{"address": pauseElectionAddress, "topics": []ethcommon.Hash{opened, {}},
				"data": hexutil.Bytes(vrword.Encode(vrword.U64(2))), "blockNumber": hexutil.Uint64(50), "padding": strings.Repeat("0", padding)}}
		})
	}

	answer(5 << 20)
	e.search(ctx, 100, *e.paused)
	require.Equal(t, map[string]float64{"unicity_vr_elections_paused_in_a_row history=partial profile=testnet": 1}, pausedMetrics(t, e))
	require.Equal(t, []float64{1}, gather(t, e)["unicity_vr_up"])
	require.Contains(t, gather(t, e), "unicity_vr_committee_size")

	answer(0) // the same answer within the limit
	e.search(ctx, 100, *e.paused)
	require.Equal(t, map[string]float64{"unicity_vr_elections_paused_in_a_row history=complete profile=testnet": 1}, pausedMetrics(t, e))
}
