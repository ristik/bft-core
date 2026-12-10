//go:build !checkpointqual

package cmd

import (
	"log/slog"

	"github.com/unicitynetwork/bft-core/core/rootchain/consensus"
)

// qualificationDuties is the duty completeness a checkpoint-started root signs with. Every build but the private qualification build
// (checkpoint_qual_duties_stub.go) has none: the duties prerequisite keeps voting closed until duty reconstruction is wired.
func qualificationDuties(*slog.Logger) consensus.DutyCompleteness { return nil }
