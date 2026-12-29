package cmd

import (
	"math/big"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/handoff/assignment"
	"github.com/unicitynetwork/bft-core/evm/registry/client"
	"github.com/unicitynetwork/bft-core/evm/registry/client/vrfake"
)

func TestGovernanceStakePreview(t *testing.T) {
	uct := func(n int64) *big.Int { return new(big.Int).Mul(big.NewInt(n), big.NewInt(1e18)) }
	seats := []vrclient.QualityStatusSeat{{ID: 1, Principal: uct(100).String(), Weight: 10, RawWeight: 10}}
	for i := 2; i <= 8; i++ {
		seats = append(seats, vrclient.QualityStatusSeat{ID: uint64(i), Principal: uct(200).String(), Weight: 20, RawWeight: 20})
	}
	var text strings.Builder
	require.NoError(t, printStakePreview(&text, seats, 4, uct(10), uct(120), uct(150)))
	require.Contains(t, text.String(), "1 of 8 below the minimum")
	require.Contains(t, text.String(), "below minimum, may leave")
	require.Contains(t, text.String(), "raw votes may fall")
	require.Contains(t, text.String(), "keep their seats and votes")
	require.NotContains(t, text.String(), "would revert")
	text.Reset()
	require.NoError(t, printStakePreview(&text, seats, 8, uct(10), uct(120), uct(150)))
	require.Contains(t, text.String(), "would revert")
}

func TestGovernanceStakePreviewQuarterLimit(t *testing.T) {
	uct := func(n int64) *big.Int { return new(big.Int).Mul(big.NewInt(n), big.NewInt(1e18)) }
	var seats []vrclient.QualityStatusSeat
	for i, stake := range []int64{100, 120, 120, 120, 140} {
		weight := uint64(stake / 10)
		seats = append(seats, vrclient.QualityStatusSeat{ID: uint64(i + 1), Principal: uct(stake).String(), Weight: weight, RawWeight: weight})
	}
	var text strings.Builder
	require.NoError(t, printStakePreview(&text, seats, 4, uct(10), uct(120), uct(200)))
	require.Contains(t, strings.Join(strings.Fields(text.String()), " "), "(140 UCT) 14 14 12 12 meets minimum")
}

func TestGovernanceStakeValues(t *testing.T) {
	uct := func(n int64) string { return new(big.Int).Mul(big.NewInt(n), big.NewInt(1e18)).String() }
	g := newGovNet(t)
	_, err := runGov(t, g.args("propose", "stake-values", "--min-bond", uct(120), "--dry-run")...)
	require.ErrorContains(t, err, "no stake values")

	g.chain.With(func(c *vrfake.Chain) {
		c.MinBond = new(big.Int).Mul(big.NewInt(100), big.NewInt(1e18))
		c.Pos = &vrfake.Pos{Quality: map[uint64]*vrfake.Quality{}}
	})
	state, err := runGov(t, g.args("list", "--json")...)
	require.NoError(t, err)
	require.Contains(t, state, `"stakeValues":{"BondUnit":`+uct(10)+`,"MinBond":`+uct(100)+`,"VotingLimit":`+uct(200)+`}`)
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
