package cmd

import (
	"context"
	"fmt"
	"math/bits"
	"strings"
	"time"

	"github.com/unicitynetwork/bft-core/evm/registry/client"
)

// The search for earlier paused elections is an extra: it has its own time budget, apart from the status read's, so that a slow endpoint
// costs no other part of the status. The exporter searches once, in the background.
var (
	pauseStatusBudget   = 5 * time.Second
	pauseExporterBudget = 2 * time.Minute
)

func unsearched(run *vrclient.PauseRun) bool {
	return run != nil && run.Elections > 0 && !run.Complete
}

// searchPause looks for the start of an incomplete run. A failure leaves the run as it is, a lower bound.
func searchPause(ctx context.Context, vr *vrclient.Client, module vrclient.ModuleView, head uint64, run vrclient.PauseRun) (vrclient.PauseRun, error) {
	_, election, err := vr.PosContracts(ctx, module)
	if err != nil {
		return run, err
	}
	return vr.SearchPause(ctx, election, head, run), nil
}

// follow continues the exporter's knowledge with this read and starts the one search of the past when it is incomplete. Called with e.mu held.
func (e *validatorExporter) follow(ctx context.Context, r *validatorStatusReport) {
	if r.ElectionsPaused == nil || r.Quality == nil {
		return
	}
	run := vrclient.FollowPause(r.Quality.LastAssessment, e.paused)
	e.paused, r.ElectionsPaused = &run, &run
	if unsearched(&run) && !e.pauseSearched {
		e.pauseSearched = true
		go e.search(ctx, r.Block, run)
	}
}

func (e *validatorExporter) search(ctx context.Context, head uint64, run vrclient.PauseRun) {
	ctx, cancel := context.WithTimeout(ctx, pauseExporterBudget)
	defer cancel()
	found, err := func() (vrclient.PauseRun, error) {
		v, err := e.flags.load()
		if err != nil {
			return run, err
		}
		ch, err := v.dialWith(ctx, false, true) // the responses are bounded, as the poll's are
		if err != nil {
			return run, err
		}
		defer ch.close()
		return searchPause(ctx, ch.vr, ch.module, head, run)
	}()
	e.mu.Lock()
	defer e.mu.Unlock()
	if err != nil {
		e.pauseSearched = false // nothing was searched: the next poll starts it again
		e.log.Warn("earlier paused elections could not be searched", "error", err)
		return
	}
	merged := e.paused.With(found)
	e.paused = &merged
	if e.rep != nil && e.rep.ElectionsPaused != nil {
		e.rep.ElectionsPaused = &merged
	}
}

func qualityProfileName(profile uint64) string {
	if profile == 2 {
		return "production"
	}
	return "testnet"
}

// pauseLine is the status line of paused committee changes, empty when the last election did not pause.
func (r *validatorStatusReport) pauseLine() string {
	p, q := r.ElectionsPaused, r.Quality
	if p == nil || p.Elections == 0 || p.Since == nil || q == nil || q.LastAssessment == nil {
		return ""
	}
	at := fmt.Sprintf("UC time %s, progress %d", time.Unix(int64(p.Since.UCTime), 0).UTC().Format(time.RFC3339), p.Since.Progress) // #nosec G115 -- a certified clock
	count, since := fmt.Sprintf("%d", p.Elections), "since "+at
	if !p.Complete {
		count, since = "at least "+count, "since "+at+" or earlier (older elections unknown)"
	}
	return fmt.Sprintf("committee changes PAUSED %s, %s election(s) in a row: %s. Joins, exits, removals and weight raises wait until an election does not pause.",
		since, count, pauseReason(q))
}

// pauseReason tells missing observations from real failures, as far as the last assessment does.
func pauseReason(q *vrclient.QualityOverview) string {
	a := q.LastAssessment
	if full := a.EvaluatedSeats * q.Turns; a.Samples < full {
		return fmt.Sprintf("not enough observations (%d of %d vote samples)", a.Samples, full)
	}
	var total uint64
	for _, s := range q.Seats {
		total += s.Weight
	}
	if !a.Historical && total != 0 && a.CollectorWeight <= total/2 {
		return fmt.Sprintf("not enough observations (vote collectors with enough samples hold %d of %d votes)", a.CollectorWeight, total)
	}
	const few = "the validators judged healthy hold no more than half of the votes"
	if a.Historical {
		return few // the votes of that committee are unknown here, so its collectors may have had too few samples
	}
	return few + ", and no single small group of vote collectors explains it"
}

// countedLine names the members the last election counted without one group of vote collectors, or is empty if it needed none.
func countedLine(q *vrclient.QualityOverview) string {
	a := q.LastAssessment
	var names []string
	for m := a.CountedMembers; m != 0; m &= m - 1 {
		seat := bits.TrailingZeros64(m)
		if !a.Historical && seat < len(q.Seats) {
			names = append(names, fmt.Sprint(q.Seats[seat].ID))
		} else {
			names = append(names, fmt.Sprint(seat))
		}
	}
	if len(names) == 0 {
		return ""
	}
	where := "counted members " + strings.Join(names, ", ")
	if a.Historical {
		where = "counted members at seats " + strings.Join(names, ", ") + " of that committee"
	}
	return where + ": they serve well apart from root turns lost at one small group of vote collectors, so the election did not pause"
}
