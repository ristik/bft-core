package cmd

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestGenesisRemovalWarningsAreAdvisory(t *testing.T) {
	for _, tc := range []struct {
		principals string
		removable  []int
		check      string
	}{
		{"4,4,4,4,3,1", []int{6}, "validator6 (weight 1, Routine) can be removed"},
		{"20000,20000,20000,10001,9999", nil, "shrink"},
		{"1,1,1,1", nil, "minimum of 4 validators"},
		{"1,1,1,1,1,1", []int{1, 2, 3, 4, 5, 6}, "EmergencyRepair"},
	} {
		t.Run(tc.principals, func(t *testing.T) {
			cmd := newQualityGenesisVotesCmd()
			var stdout, stderr bytes.Buffer
			cmd.SetOut(&stdout)
			cmd.SetErr(&stderr)
			cmd.SetArgs([]string{"--principals", tc.principals, "--bond-unit", "1"})
			require.NoError(t, cmd.Execute())
			var converted map[string][]uint64
			require.NoError(t, json.Unmarshal(stdout.Bytes(), &converted))
			require.Len(t, converted, 2)
			lines := strings.Split(strings.TrimSpace(stderr.String()), "\n")
			require.Len(t, lines, len(converted["votes"]))
			require.Contains(t, stderr.String(), tc.check)
			var allowed []int
			for i, line := range lines {
				if !strings.HasPrefix(line, "warning: ") {
					allowed = append(allowed, i+1)
				}
			}
			require.Equal(t, tc.removable, allowed)
		})
	}
}
