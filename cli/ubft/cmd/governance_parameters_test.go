package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/evm/registry/client"
	"github.com/unicitynetwork/bft-core/evm/registry/client/vrfake"
	"github.com/unicitynetwork/bft-go-base/types"
)

func timingNet(t *testing.T) *govNet {
	g := newGovNet(t)
	g.chain.With(func(c *vrfake.Chain) {
		c.Timing = vrclient.ParametersView{Timing: vrclient.TimingView{RootRound: 800, EarlyEnd: 500, BlockInterval: 10_000, T2: 18_000}, Version: 1}
	})
	return g
}

func TestGovernanceParameters(t *testing.T) {
	g := timingNet(t)
	b := g.pipeline("faster", []int{0, 1, 2}, "parameters", "--root-round", "500ms", "--early-end", "250ms")
	out, err := g.execBundle(b)
	require.NoError(t, err, out)
	out, err = runGov(t, g.args("list")...)
	require.NoError(t, err, out)
	require.Contains(t, out, "SetParameters(version=1, rootRound=500, earlyEnd=250, blockInterval=10000, t2=18000)")

	// two changes can wait, a third is refused before anybody signs it
	b = g.pipeline("slower", []int{0, 1, 2}, "parameters", "--t2", "20s")
	out, err = g.execBundle(b)
	require.NoError(t, err, out)
	_, err = runGov(t, g.args("propose", "parameters", "--t2", "21s", "--dry-run")...)
	require.ErrorContains(t, err, "TooManyPending")
	out, err = runGov(t, g.args("propose", "committee-limits", "--n-min", "4", "--n-target", "6", "--n-max", "16", "--dry-run")...)
	require.NoError(t, err, out)
}

func TestGovernanceParametersShowsTheStep(t *testing.T) {
	g := timingNet(t)
	out, err := runGov(t, g.args("propose", "parameters", "--block-interval", "8s", "--dry-run")...)
	require.NoError(t, err, out)
	require.Regexp(t, `root round +800 +800 +500 to 1499\n`, out)
	require.Regexp(t, `early end +500 +500 +100 to 800\n`, out)
	require.Regexp(t, `EVM block interval +10000 +8000 \* +4000 to 12000\n`, out)
	require.Regexp(t, `T2 of the EVM +18000 +18000 +16000 to 120000\n`, out)
}

// The command judges by the preceding record, as the roots do: a step back above the limit of T2 is possible.
func TestGovernanceParametersStepBack(t *testing.T) {
	g := timingNet(t)
	g.chain.With(func(c *vrfake.Chain) {
		old := c.Timing
		old.Timing.T2 = 150_000
		c.EarlierTiming = map[uint64]vrclient.ParametersView{38: old}
		c.Timing.Timing.T2, c.Timing.ChangeId, c.Timing.FirstBlock = 110_000, 3, 40
	})
	out, err := runGov(t, g.args("propose", "parameters", "--t2", "150s", "--dry-run")...)
	require.NoError(t, err, out)
	require.Regexp(t, `T2 of the EVM +110000 +150000 \* +16000 to 120000 or 150000\n`, out)
	_, err = runGov(t, g.args("propose", "parameters", "--t2", "149s", "--dry-run")...)
	require.ErrorContains(t, err, "is above 2m0s")

	g.chain.With(func(c *vrfake.Chain) { c.EarlierTiming = nil }) // a node without the older states
	out, err = runGov(t, g.args("propose", "parameters", "--t2", "100s", "--dry-run")...)
	require.NoError(t, err, out)
	require.Contains(t, out, "the values before those in force are not known")
	// the roots permit this return, which the node cannot tell
	out, err = runGov(t, g.args("propose", "parameters", "--t2", "150s", "--dry-run")...)
	require.ErrorContains(t, err, "not known whether the roots would accept the change")
	require.ErrorContains(t, err, "Try a node with older states")
	require.NotContains(t, out, "steps")
	// no earlier record permits this one
	_, err = runGov(t, g.args("propose", "parameters", "--t2", "150s", "--block-interval", "1s", "--dry-run")...)
	require.ErrorContains(t, err, "the roots would refuse")
}

func TestGovernanceParametersPrintsTheSteps(t *testing.T) {
	g := timingNet(t)
	out, err := runGov(t, g.args("propose", "parameters", "--block-interval", "1s", "--t2", "5s", "--dry-run")...)
	require.ErrorContains(t, err, "the roots would refuse")
	require.Contains(t, out, "5 steps lead there")
	for i, step := range [][2]int{{4000, 16000}, {2000, 10000}, {1000, 8000}, {1000, 6000}, {1000, 5000}} {
		require.Contains(t, out, fmt.Sprintf("%d: --root-round 800ms --early-end 500ms --block-interval %dms --t2 %dms\n", i+1, step[0], step[1]))
	}
	out, err = runGov(t, g.args("propose", "parameters", "--block-interval", "20s", "--t2", "5s", "--dry-run")...)
	require.Error(t, err)
	require.NotContains(t, out, "lead there", "no sequence leads to impossible values")
}

// Every step is one that the roots accept after the step before it, in both directions and with another shard.
func TestTimingSteps(t *testing.T) {
	pace := func(r, e, i, t2 uint64) certification.Pace {
		p, err := certification.PaceOfMillis(r, e, i, t2)
		require.NoError(t, err)
		require.NoError(t, p.Check())
		return p
	}
	all := []certification.Pace{pace(800, 500, 10_000, 18_000), pace(800, 500, 1_000, 5_000), pace(160, 100, 1_000, 5_000), pace(1_499, 1_000, 59_000, 120_000), pace(250, 250, 10_000, 17_000)}
	for _, from := range all {
		for _, to := range all {
			if from == to {
				continue
			}
			in := rootregistry.FoldInput{Timing: rootregistry.Timing{Current: from, Preceding: from}}
			in.Installed = map[rootregistry.ShardKey]*types.PartitionDescriptionRecord{{Partition: 9}: {PartitionID: 9, PartitionTypeID: 9, T2Timeout: 7 * time.Second,
				PartitionParams: map[string]string{certification.MinCertifiedBlockIntervalParam: "1s"}}}
			steps := timingSteps(in, to)
			require.NotEmpty(t, steps, "%s to %s", from.Millis(), to.Millis())
			for _, step := range steps {
				require.NoError(t, in.CheckTiming(step))
				in.Timing = rootregistry.Timing{Current: step, Preceding: in.Timing.Current}
			}
			require.Equal(t, to, in.Timing.Current)
		}
	}
}

func TestGovernanceParametersRefusals(t *testing.T) {
	g := timingNet(t)
	conf := &types.PartitionDescriptionRecord{Version: 1, NetworkID: 5, PartitionID: 9, PartitionTypeID: 9, T2Timeout: 4_300 * time.Millisecond,
		PartitionParams: map[string]string{certification.MinCertifiedBlockIntervalParam: "1s"}}
	raw, err := json.Marshal(conf)
	require.NoError(t, err)
	shard := filepath.Join(t.TempDir(), "shard.json")
	require.NoError(t, os.WriteFile(shard, raw, 0600))
	for name, tc := range map[string]struct {
		args []string
		want string
	}{
		"no change":              {nil, "values in force"},
		"part of a millisecond":  {[]string{"--early-end", "500500us"}, "whole milliseconds"},
		"too large a step":       {[]string{"--block-interval", "3s"}, "the roots would refuse"},
		"T2 above the limit":     {[]string{"--t2", "121s"}, "is above 2m0s"},
		"too short for a shard":  {[]string{"--early-end", "600ms", "--shard-conf", shard}, "shard 9"},
		"early end above round":  {[]string{"--root-round", "400ms"}, "the roots would refuse"},
		"not a whole second I":   {[]string{"--block-interval", "9500ms"}, "whole seconds"},
		"negative is no default": {[]string{"--t2", "-1s"}, "whole milliseconds"},
	} {
		t.Run(name, func(t *testing.T) {
			args := append([]string{"propose", "parameters", "--dry-run"}, tc.args...)
			_, err := runGov(t, g.args(args...)...)
			require.ErrorContains(t, err, tc.want)
		})
	}
	out, err := runGov(t, g.args("propose", "parameters", "--early-end", "600ms", "--dry-run")...)
	require.NoError(t, err, out)
	require.Contains(t, out, "not checked: the other shards")
	require.Regexp(t, `early end +500 +600 \* +100 to 800\n`, out)
	out, _ = runGov(t, g.args("propose", "parameters", "--early-end", "600ms", "--dry-run", "--shard-conf", shard)...)
	require.Regexp(t, `early end +500 +600 \* +100 to 574\n`, out, "the table counts the other shards")

	g.chain.With(func(c *vrfake.Chain) { c.Timing = vrclient.ParametersView{} })
	_, err = runGov(t, g.args("propose", "parameters", "--t2", "20s", "--dry-run")...)
	require.ErrorContains(t, err, "its genesis has none")
}

// The next step or the way back can wait beside the first change.
func TestGovernanceParametersAfterAWaitingChange(t *testing.T) {
	g := timingNet(t)
	b := g.pipeline("first", []int{0, 1, 2}, "parameters", "--block-interval", "8s")
	out, err := g.execBundle(b)
	require.NoError(t, err, out)
	_, err = runGov(t, g.args("propose", "parameters", "--block-interval", "10s", "--dry-run")...)
	require.ErrorContains(t, err, "values in force")
	out, err = runGov(t, g.args("propose", "parameters", "--after", "1", "--block-interval", "10s", "--dry-run")...)
	require.NoError(t, err, out)
	require.Contains(t, out, "judged as if change 1 were in force")
	require.Regexp(t, `EVM block interval +8000 +10000 \*`, out)
	_, err = runGov(t, g.args("propose", "parameters", "--block-interval", "3s", "--dry-run")...)
	require.ErrorContains(t, err, "the roots would refuse")
	out, err = runGov(t, g.args("propose", "parameters", "--after", "1", "--block-interval", "3s", "--dry-run")...)
	require.NoError(t, err, "the step from the waiting values counts: %s", out)
	for _, id := range []string{"0", "2"} {
		_, err = runGov(t, g.args("propose", "parameters", "--after", id, "--block-interval", "10s", "--dry-run")...)
		require.Error(t, err, id)
	}

	out, err = runGov(t, g.args("list", "--json")...)
	require.NoError(t, err, out)
	var state struct{ Timing vrclient.ParametersView }
	require.NoError(t, json.Unmarshal([]byte(out[strings.Index(out, "{"):]), &state))
	require.Equal(t, vrclient.TimingView{RootRound: 800, EarlyEnd: 500, BlockInterval: 10_000, T2: 18_000}, state.Timing.Timing)
}
