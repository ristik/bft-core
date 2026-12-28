package cmd

import (
	"math/big"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/handoff/assignment"
	"github.com/unicitynetwork/bft-core/evm/registry/client/vrfake"
)

func TestGovernanceStakeValues(t *testing.T) {
	uct := func(n int64) string { return new(big.Int).Mul(big.NewInt(n), big.NewInt(1e18)).String() }
	g := newGovNet(t)
	_, err := runGov(t, g.args("propose", "stake-values", "--min-bond", uct(120), "--dry-run")...)
	require.ErrorContains(t, err, "no stake values")

	g.chain.With(func(c *vrfake.Chain) {
		c.MinBond = new(big.Int).Mul(big.NewInt(100), big.NewInt(1e18))
		c.Pos = &vrfake.Pos{Quality: map[uint64]*vrfake.Quality{}}
	})
	for _, args := range [][]string{{"--min-bond", uct(125)}, {"--min-bond", uct(90)}, {"--voting-limit", uct(10 * (assignment.MaxSeatVotes + 1))}, {"--min-bond", uct(160), "--voting-limit", uct(150)}} {
		_, err = runGov(t, g.args(append([]string{"propose", "stake-values", "--dry-run"}, args...)...)...)
		require.ErrorContains(t, err, "StakeValues", args)
	}
	_, err = runGov(t, g.args("propose", "stake-values", "--min-bond", "120 UCT", "--dry-run")...)
	require.ErrorContains(t, err, "base units")
	_, err = runGov(t, g.args("propose", "stake-values", "--min-bond", uct(100), "--voting-limit", uct(200), "--dry-run")...)
	require.ErrorContains(t, err, "values in force")

	// a value that is not given stays
	b := g.pipeline("minimum", []int{0, 1, 2}, "stake-values", "--min-bond", uct(120))
	out, err := g.execBundle(b)
	require.NoError(t, err, out)
	out, err = runGov(t, g.args("list")...)
	require.NoError(t, err, out)
	require.Contains(t, out, "SetStakeValues(minimumBond="+uct(120)+", votingLimit="+uct(200)+")")

	// only one at a time, before anybody signs a second one
	_, err = runGov(t, g.args("propose", "stake-values", "--voting-limit", uct(180), "--dry-run")...)
	require.ErrorContains(t, err, "TooManyPending")
}
