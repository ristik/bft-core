package cmd

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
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

	g.chain.With(func(c *vrfake.Chain) { c.Timing = vrclient.ParametersView{} })
	_, err = runGov(t, g.args("propose", "parameters", "--t2", "20s", "--dry-run")...)
	require.ErrorContains(t, err, "its genesis has none")
}
