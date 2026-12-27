package consensus

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/core/steptrace"
)

// A leader's build that waits for its handoff records is logged once, with the wait in that phase; a quick build is not logged.
func TestSlowProposalBuildNamesThePhase(t *testing.T) {
	var wait time.Duration
	refusal := error(nil)
	cm, _, propose := refusingLeader(t, func() [][]byte {
		time.Sleep(wait)
		return nil
	}, &refusal)
	var buf bytes.Buffer
	cm.log = slog.New(slog.NewTextHandler(&buf, nil))
	slow := func() (lines []string) {
		for _, l := range strings.Split(buf.String(), "\n") {
			if strings.Contains(l, `msg="`+steptrace.Message+`"`) {
				lines = append(lines, l)
			}
		}
		return lines
	}

	propose()
	require.Empty(t, slow(), "a quick build is not logged")

	wait = steptrace.Threshold + 50*time.Millisecond
	propose()
	got := slow()
	require.Len(t, got, 1)
	require.Contains(t, got[0], "step=proposalBuild")
	require.Regexp(t, `handoffRecordsMs=[2-9]\d\d `, got[0])
	require.Contains(t, got[0], "restMs=")
}
