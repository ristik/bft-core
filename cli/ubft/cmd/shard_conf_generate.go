package cmd

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/spf13/cobra"
	"github.com/unicitynetwork/bft-go-base/types"
	"github.com/unicitynetwork/bft-go-base/util"

	epochtrust "github.com/unicitynetwork/bft-core/core/epoch/trust"
	"github.com/unicitynetwork/bft-core/core/handoff/assignment"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-core/core/shardnode"
	"github.com/unicitynetwork/bft-core/core/weightvalidation"
)

type (
	ShardConfGenerateFlags struct {
		*baseFlags

		NetworkID                 uint16
		PartitionID               uint32
		PartitionTypeID           uint32
		ShardID                   string
		Epoch                     uint64
		EpochStart                uint64
		T2Timeout                 uint32
		NodeInfoFiles             []string
		PartitionParams           map[string]string
		MinCertifiedBlockInterval time.Duration
		SuccessorDerivation       bool
		GovernedGenesis           bool
		ValidatorWeights          []string
	}
)

func shardConfGenerateCmd(baseFlags *baseFlags) *cobra.Command {
	flags := &ShardConfGenerateFlags{baseFlags: baseFlags}
	var cmd = &cobra.Command{
		Use:   "generate",
		Short: "Generate a new shard configuration",
		RunE: func(cmd *cobra.Command, args []string) error {
			return shardConfGenerate(flags)
		},
	}
	cmd.Flags().Uint16Var(&flags.NetworkID, "network-id", 0, "network identifier")
	cmd.Flags().Uint32Var(&flags.PartitionID, "partition-id", 0, "partition identifier")
	cmd.Flags().Uint32Var(&flags.PartitionTypeID, "partition-type-id", 0, "partition type identifier")
	cmd.Flags().StringVar(&flags.ShardID, "shard-id", "0x80", "the shard id in hex format with 0x prefix")

	cmd.Flags().Uint64Var(&flags.Epoch, "epoch", 0, "epoch assigned to this configuration, must be one greater than the epoch of the previous configuration")
	cmd.Flags().Uint64Var(&flags.EpochStart, "epoch-start", 0, "root round in which this configuration is activated")
	cmd.Flags().Uint32Var(&flags.T2Timeout, "t2-timeout", 2500, "T2 timeout in milliseconds")
	if err := cmd.MarkFlagRequired("epoch-start"); err != nil {
		panic(err)
	}
	cmd.Flags().StringSliceVarP(&flags.NodeInfoFiles, "node-info", "n", []string{}, "path to node info files")
	cmd.Flags().StringToStringVar(&flags.PartitionParams, "partition-params", nil, "partition parameters as key=value pairs")
	cmd.Flags().DurationVar(&flags.MinCertifiedBlockInterval, "min-certified-block-interval", 0, "minimum certified block interval enforced by shard signers (zero disables the wait)")

	cmd.Flags().BoolVar(&flags.SuccessorDerivation, "successor-derivation", false, "validate the EVM cadence for handoffs with successor derivation")

	cmd.Flags().BoolVar(&flags.GovernedGenesis, "governed-genesis", false, "generate an explicitly governed weighted EVM genesis")
	cmd.Flags().StringSliceVar(&flags.ValidatorWeights, "validator-weights", nil, "exact voting weights, in node-info order, for a governed genesis")
	return cmd
}

// checkEVMPace requires all relations of the timing values that a governed change can replace later. They are rules of the EVM shard: another
// shard may have an interval that is not a whole number of seconds.
func checkEVMPace(conf *types.PartitionDescriptionRecord, pace certification.Pace) error {
	if conf.PartitionTypeID != epochtrust.EVMPartitionTypeID || pace.RootRound == 0 || pace.BlockInterval == 0 {
		return nil
	}
	if err := pace.Check(); err != nil {
		return fmt.Errorf("invalid shard configuration: %w", err)
	}
	return nil
}

func shardConfGenerate(flags *ShardConfGenerateFlags) error {
	if err := os.MkdirAll(flags.HomeDir, 0700); err != nil { // -rwx------
		return fmt.Errorf("failed to create output directory: %w", err)
	}

	nodes, err := loadNodeInfoFiles(flags.NodeInfoFiles)
	if err != nil {
		return fmt.Errorf("failed to read node genesis files: %w", err)
	}

	// verify all nodes belong to the same network and partition
	if len(nodes) == 0 && flags.Epoch == 0 {
		return errors.New("at least one node info file must be provided for the first epoch")
	}

	// parse the shardID
	shardID := types.ShardID{}
	if err = shardID.UnmarshalText([]byte(flags.ShardID)); err != nil {
		return fmt.Errorf("failed to parse shard id: %w", err)
	}

	shardConf := &types.PartitionDescriptionRecord{
		Version:         1,
		NetworkID:       types.NetworkID(flags.NetworkID),
		PartitionID:     types.PartitionID(flags.PartitionID),
		PartitionTypeID: types.PartitionTypeID(flags.PartitionTypeID),
		ShardID:         shardID,
		Epoch:           flags.Epoch,
		EpochStart:      flags.EpochStart,
		TypeIDLen:       8,
		UnitIDLen:       256,
		T2Timeout:       time.Duration(flags.T2Timeout) * time.Millisecond,
		Validators:      nodes,
		PartitionParams: flags.PartitionParams,
	}

	if flags.MinCertifiedBlockInterval != 0 {
		if _, exists := shardConf.PartitionParams[shardnode.MinCertifiedBlockIntervalParam]; exists {
			return fmt.Errorf("set either --min-certified-block-interval or partition parameter %s", shardnode.MinCertifiedBlockIntervalParam)
		}
		if shardConf.PartitionParams == nil {
			shardConf.PartitionParams = make(map[string]string)
		}
		shardConf.PartitionParams[shardnode.MinCertifiedBlockIntervalParam] = flags.MinCertifiedBlockInterval.String()
	}
	if _, set := shardConf.PartitionParams[certification.RootRoundLengthParam]; flags.GovernedGenesis && !set {
		if shardConf.PartitionParams == nil {
			shardConf.PartitionParams = make(map[string]string)
		}
		shardConf.PartitionParams[certification.RootRoundLengthParam] = consensus.NewNetworkRootRound.String()
	}
	pace, err := certification.PaceOf(shardConf)
	if err != nil {
		return fmt.Errorf("invalid shard configuration: %w", err)
	}
	if pace.RootRound != 0 {
		if err := consensus.ValidateRootRoundLength(pace.RootRound, consensus.NewConsensusParams().LocalTimeout); err != nil {
			return fmt.Errorf("invalid shard configuration: %w", err)
		}
	}
	if flags.SuccessorDerivation || flags.GovernedGenesis {
		if err := storage.ValidatePrepareFreezeCadence(shardConf); err != nil {
			return fmt.Errorf("invalid shard configuration: %w", err)
		}
	}
	interval, err := shardnode.MinCertifiedBlockInterval(shardConf)
	if err != nil {
		return fmt.Errorf("invalid shard configuration: %w", err)
	}
	// the two checks a shard node makes when it starts, for a node that builds at the certified interval
	rootBlockRate := consensus.ShardRootBlockRate(pace)
	if err := shardnode.CheckCertifiedBlockInterval(interval, interval, pace.T2, rootBlockRate); err != nil {
		return fmt.Errorf("invalid shard configuration: %w", err)
	}
	if err := shardnode.CheckBlockInterval(interval, pace.T2, rootBlockRate); err != nil {
		return fmt.Errorf("invalid shard configuration: %w", err)
	}
	if err := checkEVMPace(shardConf, pace); err != nil {
		return err
	}
	profile, err := assignment.QualityProfile(shardConf)
	if err != nil {
		return err
	}
	if flags.GovernedGenesis != (profile != 0) || (!flags.GovernedGenesis && len(flags.ValidatorWeights) != 0) {
		return errors.New("the governed genesis flag, quality profile and weighted input must agree")
	}
	if flags.GovernedGenesis {
		if shardConf.PartitionTypeID != epochtrust.EVMPartitionTypeID || flags.Epoch != 0 || !epochtrust.CouplingRequired(shardConf) {
			return errors.New("governed genesis requires a coupled EVM genesis configuration")
		}
		if err := storage.CheckGenesisShards([]*types.PartitionDescriptionRecord{shardConf}); err != nil {
			return fmt.Errorf("invalid shard configuration: %w", err)
		}
		if err := applyRootWeights(nodes, flags.ValidatorWeights); err != nil {
			return err
		}
		err = weightvalidation.PDR(shardConf, weightvalidation.RoleEVM, weightvalidation.ModeWeighted)
	} else {
		err = shardConf.IsValid()
	}
	if err != nil {
		return fmt.Errorf("invalid shard configuration: %w", err)
	}

	if err := storage.AssignIndependentEVMIDs(shardConf); err != nil {
		return err
	}

	fileName := fmt.Sprintf("shard-conf-%d_%d.json", flags.PartitionID, flags.Epoch)
	outputFile := filepath.Join(flags.HomeDir, fileName)
	if err = util.WriteJsonFile(outputFile, epochtrust.CanonicalPDR(shardConf)); err != nil {
		return fmt.Errorf("failed to save '%s': %w", outputFile, err)
	}
	return nil
}
