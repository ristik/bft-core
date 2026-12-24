package cmd

import (
	"context"
	"fmt"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/unicitynetwork/bft-core/evm/registry/client"
)

func (r *validatorStatusReport) readPause(ctx context.Context, vr *vrclient.Client, module vrclient.ModuleView, prior *vrclient.PauseRun) {
	last := r.Quality.LastAssessment
	var election common.Address
	if last != nil && last.Mode == "Hold" { // only a pause reads the election's logs
		var err error
		if _, election, err = vr.PosContracts(ctx, module); err != nil {
			r.Unknown = append(r.Unknown, "election contract for paused elections: "+err.Error())
			return
		}
	}
	run := vr.PauseRun(ctx, election, r.Block, last, prior)
	r.ElectionsPaused = &run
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
		since, count, pauseReason(q, p.Turns))
}

// pauseReason tells missing observations from real failures, as far as the last assessment does.
func pauseReason(q *vrclient.QualityOverview, turns uint64) string {
	a := q.LastAssessment
	if full := a.EvaluatedSeats * turns; turns != 0 && a.Samples < full {
		return fmt.Sprintf("not enough observations (%d of %d vote samples)", a.Samples, full)
	}
	var total uint64
	for _, s := range q.Seats {
		total += s.Weight
	}
	if !a.Historical && total != 0 && a.CollectorWeight <= total/2 {
		return fmt.Sprintf("not enough observations (vote collectors with enough samples hold %d of %d votes)", a.CollectorWeight, total)
	}
	return "the validators judged healthy hold no more than half of the votes"
}
