package cmd

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-go-base/types"
	"github.com/unicitynetwork/bft-go-base/util"

	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-core/core/shardnode"
	testobserve "github.com/unicitynetwork/bft-core/internal/testutils/observability"
)

func TestShardConf_Generate(t *testing.T) {
	logF := testobserve.NewFactory(t)
	homeDir := t.TempDir()

	cmd := New(logF)
	cmd.baseCmd.SetArgs([]string{
		"shard-node", "init", "--home", homeDir, "--generate",
	})
	require.NoError(t, cmd.Execute(context.Background()))

	nodeInfoFile := filepath.Join(homeDir, nodeInfoFileName)

	cmd = New(logF)
	cmd.baseCmd.SetArgs([]string{
		"shard-conf", "generate",
		"--home", homeDir,
		"--node-info", nodeInfoFile,
		"--network-id", "5",
		"--partition-id", "99",
		"--partition-type-id", "1",
		"--epoch", "8",
		"--epoch-start", "100",
		"--partition-params", "dFG=6",
	})
	require.NoError(t, cmd.Execute(context.Background()))

	// verify the resulting file
	rec, err := util.ReadJsonFile(filepath.Join(homeDir, "shard-conf-99_8.json"), &types.PartitionDescriptionRecord{})
	require.NoError(t, err)
	require.Equal(t, types.NetworkID(5), rec.NetworkID)
	require.Equal(t, types.PartitionID(99), rec.PartitionID)
	require.Equal(t, types.ShardID{}, rec.ShardID)
	require.Equal(t, uint64(8), rec.Epoch)
	require.Equal(t, uint64(100), rec.EpochStart)
	require.Len(t, rec.Validators, 1)
	require.Len(t, rec.PartitionParams, 1)
	require.Equal(t, "6", rec.PartitionParams["dFG"])

	for _, tc := range []struct {
		flag string
		t2   string
		want time.Duration
		bad  bool
	}{
		{flag: "1s", t2: "5000", want: time.Second},
		{flag: "1s", t2: "1100", bad: true},
		{flag: "0", t2: "2500"},
		{flag: "-1s", t2: "5000", bad: true},
		{flag: "2500ms", t2: "2500", bad: true},
	} {
		t.Run(tc.flag+"_"+tc.t2, func(t *testing.T) {
			home := t.TempDir()
			cmd := New(logF)
			cmd.baseCmd.SetArgs([]string{
				"shard-conf", "generate", "--home", home, "--network-id", "5",
				"--partition-id", "8", "--partition-type-id", "8", "--epoch", "1",
				"--epoch-start", "100", "--t2-timeout", tc.t2, "--min-certified-block-interval", tc.flag,
			})
			err := cmd.Execute(t.Context())
			if tc.bad {
				require.ErrorContains(t, err, shardnode.MinCertifiedBlockIntervalParam)
				return
			}
			require.NoError(t, err)
			conf, err := util.ReadJsonFile(filepath.Join(home, "shard-conf-8_1.json"), &types.PartitionDescriptionRecord{})
			require.NoError(t, err)
			got, err := shardnode.MinCertifiedBlockInterval(conf)
			require.NoError(t, err)
			require.Equal(t, tc.want, got)
			if tc.want == 0 {
				require.NotContains(t, conf.PartitionParams, shardnode.MinCertifiedBlockIntervalParam)
			}
		})
	}
}

func TestShardConfGenerateRevision4Cadence(t *testing.T) {
	logF := testobserve.NewFactory(t)
	nodeHome := t.TempDir()
	cmd := New(logF)
	cmd.baseCmd.SetArgs([]string{"shard-node", "init", "--home", nodeHome, "--generate"})
	require.NoError(t, cmd.Execute(t.Context()))
	for _, tc := range []struct {
		interval, t2, nominal, refusal string
		window                         uint64
	}{
		{interval: "10000ms", t2: "20000", window: 30},
		{interval: "40000ms", t2: "58000", window: 120},
		{interval: "45000ms", t2: "65000", refusal: "Prepare freeze window exceeds 120 rounds"},
		{interval: "10000ms", t2: "20000", nominal: "invalid", refusal: storage.NominalRootRoundDurationParam},
	} {
		t.Run(tc.interval+tc.nominal, func(t *testing.T) {
			home := t.TempDir()
			args := []string{"shard-conf", "generate", "--successor-derivation", "--home", home,
				"--node-info", filepath.Join(nodeHome, nodeInfoFileName), "--network-id", "5",
				"--partition-id", "8", "--partition-type-id", "8", "--epoch-start", "1",
				"--t2-timeout", tc.t2, "--min-certified-block-interval", tc.interval}
			if tc.nominal != "" {
				args = append(args, "--partition-params", storage.NominalRootRoundDurationParam+"="+tc.nominal)
			}
			cmd := New(logF)
			cmd.baseCmd.SetArgs(args)
			err := cmd.Execute(t.Context())
			path := filepath.Join(home, "shard-conf-8_0.json")
			if tc.refusal != "" {
				require.ErrorContains(t, err, tc.refusal)
				require.NoFileExists(t, path)
				return
			}
			require.NoError(t, err)
			conf, err := util.ReadJsonFile(path, &types.PartitionDescriptionRecord{})
			require.NoError(t, err)
			pace, err := certification.PaceOf(conf)
			require.NoError(t, err)
			window, err := storage.PrepareFreezeRounds(pace)
			require.NoError(t, err)
			require.Equal(t, tc.window, window)
			activation, ok := storage.PrepareActivationRoundForWindow(100, window)
			require.True(t, ok)
			require.Equal(t, 100+tc.window+8, activation)
		})
	}
}

func TestGovernedGenesisSetsTheRootRoundLength(t *testing.T) {
	logF := testobserve.NewFactory(t)
	var infos []string
	for range 4 {
		home := t.TempDir()
		cmd := New(logF)
		cmd.baseCmd.SetArgs([]string{"shard-node", "init", "--home", home, "--generate"})
		require.NoError(t, cmd.Execute(t.Context()))
		infos = append(infos, "--node-info", filepath.Join(home, nodeInfoFileName))
	}
	const governed = "validator_coupling=true,validator_quality_profile=2,validator_quality_bond_unit=1"
	for _, tc := range []struct {
		name, params, want string
		t2, interval       string
		window             uint64
		refused            string
	}{
		{name: "default", params: governed, want: "800ms", t2: "18000", interval: "8s", window: 30},
		{name: "chosen", params: governed + ",nominal_root_round_duration=1s", want: "1s", t2: "18000", interval: "8s", window: 24},
		{name: "T2 too short", params: governed, t2: "10000", interval: "8s", refused: "cannot cover"},
		// the interval, 5 s in which a follower waits for its leader, and two short root rounds
		{name: "least T2", params: governed, want: "800ms", t2: "14000", interval: "8s", window: 30},
		{name: "T2 too short for a follower", params: governed, t2: "13999", interval: "8s", refused: "needs a shard T2 of at least 14s"},
		// the roots start with 100 ms to less than half their timeout of 3 s
		{name: "shortest", params: governed + ",nominal_root_round_duration=100ms", want: "100ms", t2: "18000", interval: "1s", window: 30},
		{name: "too short", params: governed + ",nominal_root_round_duration=99ms", t2: "18000", interval: "1s", refused: "root round length"},
		{name: "longest", params: governed + ",nominal_root_round_duration=1499ms", want: "1499ms", t2: "18000", interval: "8s", window: 24},
		{name: "too long", params: governed + ",nominal_root_round_duration=1500ms", t2: "18000", interval: "8s", refused: "root round length"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			cmd := New(logF)
			cmd.baseCmd.SetArgs(append([]string{"shard-conf", "generate", "--governed-genesis", "--home", home, "--network-id", "5",
				"--partition-id", "8", "--partition-type-id", "8", "--epoch-start", "1", "--t2-timeout", tc.t2,
				"--min-certified-block-interval", tc.interval, "--validator-weights", "1000,1000,1000,1000", "--partition-params", tc.params}, infos...))
			err := cmd.Execute(t.Context())
			if tc.refused != "" {
				require.ErrorContains(t, err, tc.refused)
				require.NoFileExists(t, filepath.Join(home, "shard-conf-8_0.json"))
				return
			}
			require.NoError(t, err)
			conf, err := util.ReadJsonFile(filepath.Join(home, "shard-conf-8_0.json"), &types.PartitionDescriptionRecord{})
			require.NoError(t, err)
			require.Equal(t, tc.want, conf.PartitionParams[certification.RootRoundLengthParam])
			pace, err := certification.PaceOf(conf)
			require.NoError(t, err)
			window, err := storage.PrepareFreezeRounds(pace)
			require.NoError(t, err)
			require.Equal(t, tc.window, window)
		})
	}
}

// The EVM shard's timing values can be replaced later, so they keep all relations from the start. Other shards have only the T2 checks.
func TestShardConfGenerateTimingRelations(t *testing.T) {
	logF := testobserve.NewFactory(t)
	nodeHome := t.TempDir()
	cmd := New(logF)
	cmd.baseCmd.SetArgs([]string{"shard-node", "init", "--home", nodeHome, "--generate"})
	require.NoError(t, cmd.Execute(t.Context()))
	for _, tc := range []struct {
		partitionType, interval, refusal string
	}{
		{"8", "1s", ""},
		{"8", "1500ms", "not a positive number of whole seconds"},
		{"7", "1500ms", ""},
		{"7", "8s", "cannot cover"},
	} {
		t.Run(tc.partitionType+" "+tc.interval, func(t *testing.T) {
			home := t.TempDir()
			cmd := New(logF)
			cmd.baseCmd.SetArgs([]string{"shard-conf", "generate", "--home", home, "--node-info", filepath.Join(nodeHome, nodeInfoFileName), "--network-id", "5",
				"--partition-id", "9", "--partition-type-id", tc.partitionType, "--epoch-start", "1", "--t2-timeout", "9000", "--min-certified-block-interval", tc.interval,
				"--partition-params", certification.RootRoundLengthParam + "=800ms"})
			err := cmd.Execute(t.Context())
			if tc.refusal != "" {
				require.ErrorContains(t, err, tc.refusal)
				return
			}
			require.NoError(t, err)
		})
	}
}
