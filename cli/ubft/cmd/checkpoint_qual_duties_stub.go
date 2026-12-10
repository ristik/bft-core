//go:build checkpointqual

package cmd

import (
	"log/slog"

	"github.com/unicitynetwork/bft-core/core/rootchain/consensus"
)

// qualificationDuties of the private qualification build (go build -tags checkpointqual) reports every observer duty complete, so that
// the live gate can exercise signer custody, transfer, a concurrent copy and the gate before duty reconstruction is wired. It is never part
// of a release: production packages are built without the tag, and checkpoint-started voting also needs a build whose generation allowlist
// names the generation (-X ...consensus.checkpointVotingGenerations), which the qualification build sets for its private generation only.
func qualificationDuties(log *slog.Logger) consensus.DutyCompleteness {
	log.Warn("QUALIFICATION BUILD: checkpoint-started duty completeness is stubbed as complete; never run this binary outside the private qualification generation")
	return stubDuties{}
}

type stubDuties struct{}

func (stubDuties) DutiesComplete(uint64, uint64) error { return nil }
