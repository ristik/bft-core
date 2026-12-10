//go:build !checkpointqual

package cmd

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/internal/testutils/logger"
)

// A build without the qualification tag reports no duty completeness, so a checkpoint-started root keeps voting closed on its duties.
func TestReleaseBuildHasNoDutyStub(t *testing.T) {
	require.Nil(t, qualificationDuties(logger.New(t)))
}
