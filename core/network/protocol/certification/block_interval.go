package certification

import (
	"fmt"
	"time"

	"github.com/unicitynetwork/bft-go-base/types"
)

// MinCertifiedBlockIntervalParam is a Go duration in the shard configuration's partition parameters.
const MinCertifiedBlockIntervalParam = "min_certified_block_interval"

// RootRoundLengthParam is the length of a root round, a Go duration in the EVM shard's partition parameters. The genesis configuration sets it
// for the network: the pace of the roots, the round count of every shard's T2 and the Prepare window follow from it.
const RootRoundLengthParam = "nominal_root_round_duration"

// ConfiguredRootRoundLength reads RootRoundLengthParam. Zero means that the configuration does not set it.
func ConfiguredRootRoundLength(conf *types.PartitionDescriptionRecord) (time.Duration, error) {
	value, ok := conf.PartitionParams[RootRoundLengthParam]
	if !ok {
		return 0, nil
	}
	length, err := time.ParseDuration(value)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", RootRoundLengthParam, err)
	}
	if length <= 0 {
		return 0, fmt.Errorf("%s must be positive", RootRoundLengthParam)
	}
	return length, nil
}

// ConfiguredBlockInterval reads the installed minimum duration between certifications.
// An absent parameter or zero is off.
func ConfiguredBlockInterval(conf *types.PartitionDescriptionRecord) (time.Duration, error) {
	value, ok := conf.PartitionParams[MinCertifiedBlockIntervalParam]
	if !ok {
		return 0, nil
	}
	interval, err := time.ParseDuration(value)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", MinCertifiedBlockIntervalParam, err)
	}
	if interval < 0 {
		return 0, fmt.Errorf("%s must be nonnegative", MinCertifiedBlockIntervalParam)
	}
	return interval, nil
}
