package cmd

import (
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus"
)

// TestRootNodeRunChecksTheTargetBlockIntervalAtEntry (review #1172, sol 3): the command refuses an explicit 0 and anything under 100 ms
// or at LocalTimeout/2 before anything else runs (the bad operator source below would otherwise be the first refusal), and leaves the
// network's round length alone without the flag. A binary without test hooks refuses the flag with every value.
func TestRootNodeRunChecksTheTargetBlockIntervalAtEntry(t *testing.T) {
	run := func(args ...string) error {
		cmd := rootNodeRunCmd(&baseFlags{})
		cmd.SetArgs(append(args, "--operator-allowed-sources=banana"))
		cmd.SilenceUsage, cmd.SilenceErrors = true, true
		return cmd.Execute()
	}
	if !testBuild {
		for _, v := range []string{"0", "450ms", "5s"} {
			require.ErrorIs(t, run("--target-block-interval="+v), errTargetBlockInterval, v)
		}
		require.ErrorContains(t, run(), "operator-allowed-sources", "without the flag the next entry check refuses")
		return
	}
	for _, v := range []string{"0", "0s", "99ms", "1500ms", "5s"} {
		err := run("--target-block-interval=" + v)
		require.ErrorIs(t, err, consensus.ErrTargetBlockInterval, v)
		require.ErrorContains(t, err, "--target-block-interval", v)
	}
	for _, args := range [][]string{nil, {"--target-block-interval=100ms"}, {"--target-block-interval=1499ms"}} {
		err := run(args...)
		require.NotErrorIs(t, err, consensus.ErrTargetBlockInterval, args)
		require.ErrorContains(t, err, "operator-allowed-sources", "the next entry check refuses: the target passed")
	}
	require.Equal(t, "0s", rootNodeRunCmd(&baseFlags{}).Flags().Lookup("target-block-interval").DefValue)
}

// TestTheB1RegistryFlagIsAcceptedAndHasNoEffect: deployments still pass it. The registry's member ceiling follows from the chain's EVM shard
// configuration (#1495), so a root with the flag and one without it judge every block alike; it needs no other flag either.
func TestTheB1RegistryFlagIsAcceptedAndHasNoEffect(t *testing.T) {
	cmd := rootNodeRunCmd(&baseFlags{})
	require.NotEmpty(t, cmd.Flags().Lookup("b1-registry").Deprecated)
	cmd.SetArgs([]string{"--b1-registry", "--operator-allowed-sources=banana"})
	cmd.SilenceUsage, cmd.SilenceErrors = true, true
	require.ErrorContains(t, cmd.Execute(), "operator-allowed-sources", "the flag passed")
}
