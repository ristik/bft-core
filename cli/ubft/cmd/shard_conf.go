package cmd

import (
	"fmt"
	"path/filepath"

	"github.com/spf13/cobra"
	"github.com/unicitynetwork/bft-go-base/types"
	"github.com/unicitynetwork/bft-go-base/util"

	epochtrust "github.com/unicitynetwork/bft-core/core/epoch/trust"
	"github.com/unicitynetwork/bft-core/core/shardnode"
)

const shardConfFileName = "shard-conf.json"

type (
	shardConfFlags struct {
		ShardConfFiles []string
	}
)

func newShardConfCmd(baseConfig *baseFlags) *cobra.Command {
	var cmd = &cobra.Command{
		Use:   "shard-conf",
		Short: "Tools to work with shard configuration files",
	}
	cmd.AddCommand(shardConfGenerateCmd(baseConfig))
	cmd.AddCommand(shardConfCertifiedBlockIntervalFlagCmd())
	return cmd
}

func shardConfCertifiedBlockIntervalFlagCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "certified-block-interval-flag <shard-conf>",
		Short: "Print the required startup flag for an enabled certified block interval",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			conf, err := util.ReadJsonFile(args[0], &types.PartitionDescriptionRecord{})
			if err != nil {
				return fmt.Errorf("loading shard configuration: %w", err)
			}
			interval, err := shardnode.MinCertifiedBlockInterval(conf)
			if err != nil {
				return fmt.Errorf("invalid shard configuration: %w", err)
			}
			if interval > 0 {
				_, err = fmt.Fprintln(cmd.OutOrStdout(), "--"+requireCertifiedBlockIntervalV1Flag)
			}
			return err
		},
	}
}

func (f *shardConfFlags) addShardConfFlags(cmd *cobra.Command, acceptMany bool) {
	cmd.Flags().StringSliceVarP(&f.ShardConfFiles, "shard-conf", "s", []string{},
		fmt.Sprintf("path to shard conf (default: %s)", filepath.Join("$UBFT_HOME", shardConfFileName)))
}

func (f *shardConfFlags) loadShardConfs(baseFlags *baseFlags) ([]*types.PartitionDescriptionRecord, error) {
	shardConfs := make([]*types.PartitionDescriptionRecord, len(f.ShardConfFiles))
	for i, shardConfFile := range f.ShardConfFiles {
		if err := baseFlags.loadConf(shardConfFile, shardConfFileName, &shardConfs[i]); err != nil {
			return nil, err
		}
		shardConfs[i] = epochtrust.CanonicalPDR(shardConfs[i])
	}
	return shardConfs, nil
}
