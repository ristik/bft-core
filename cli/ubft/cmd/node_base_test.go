package cmd

import (
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

func TestNodeMaxConnectionsPerIP(t *testing.T) {
	base := &baseFlags{}
	for name, cmd := range map[string]*cobra.Command{
		"root": rootNodeRunCmd(base), "shard": shardNodeRunCmd(base),
		"restore": shardNodeRestoreCmd(base), "doctor": shardNodeDoctorCmd(base),
	} {
		t.Run(name, func(t *testing.T) {
			limit, err := cmd.Flags().GetInt("max-connections-per-ip")
			require.NoError(t, err)
			require.Equal(t, 64, limit)
			for _, value := range []string{"0", "-1"} {
				require.NoError(t, cmd.ParseFlags([]string{"--max-connections-per-ip", value}))
				require.ErrorContains(t, cmd.PreRunE(cmd, nil), "max-connections-per-ip")
			}
			require.NoError(t, cmd.ParseFlags([]string{"--max-connections-per-ip", "12"}))
			require.NoError(t, cmd.PreRunE(cmd, nil))
		})
	}
}
