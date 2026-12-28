package certification

import (
	"fmt"
	"math"
	"time"

	"github.com/unicitynetwork/bft-go-base/types"
)

const (
	// MinCertifiedBlockIntervalParam is a Go duration in the shard configuration's partition parameters.
	MinCertifiedBlockIntervalParam = "min_certified_block_interval"
	// RootRoundLengthParam is the length of a root round, a Go duration in the EVM shard's partition parameters. The genesis configuration sets
	// it for the network: the pace of the roots, the round count of every shard's T2 and the Prepare window follow from it.
	RootRoundLengthParam = "nominal_root_round_duration"
	// prepareWindowBlocks is the Prepare window in EVM blocks.
	prepareWindowBlocks = 3
)

// Pace holds the agreed timing values of the roots and the EVM shard. Code that needs one takes it from here and not from the configuration,
// so that a later change of the values on a running network has one place to come from (storage.PaceAt).
type Pace struct {
	// RootRound is the length of a root round, zero if the network does not set it.
	RootRound time.Duration
	// EarlyEnd is the least duration of a root round in which a shard request waits: 500 ms of 800. Two seconds to a certificate need it this
	// short, and the votes of distant members need it this long. Zero if rounds do not end early.
	EarlyEnd time.Duration
	// T2 is the timeout of the EVM shard.
	T2 time.Duration
	// BlockInterval is the least duration between two certifications of the EVM shard, zero if there is none.
	BlockInterval time.Duration
	// PrepareWindow is the time from a Prepare to the end of its window.
	PrepareWindow time.Duration
}

// PaceOf reads the pace that a shard configuration sets. It is the only reader of these configuration keys.
func PaceOf(conf *types.PartitionDescriptionRecord) (Pace, error) {
	length, set, err := duration(conf, RootRoundLengthParam)
	if err != nil {
		return Pace{}, err
	}
	if set && length <= 0 {
		return Pace{}, fmt.Errorf("%s must be positive", RootRoundLengthParam)
	}
	interval, _, err := duration(conf, MinCertifiedBlockIntervalParam)
	if err != nil {
		return Pace{}, err
	}
	if interval < 0 {
		return Pace{}, fmt.Errorf("%s must be nonnegative", MinCertifiedBlockIntervalParam)
	}
	if interval > math.MaxInt64/prepareWindowBlocks {
		return Pace{}, fmt.Errorf("%s %s is too long", MinCertifiedBlockIntervalParam, interval)
	}
	return Pace{
		RootRound:     length,
		EarlyEnd:      earlyEndOf(length),
		T2:            conf.T2Timeout,
		BlockInterval: interval,
		PrepareWindow: prepareWindowBlocks * interval,
	}, nil
}

// earlyEndOf is the early end that goes with the round length of a genesis configuration, in whole milliseconds and not below the least one.
func earlyEndOf(length time.Duration) time.Duration {
	if length == 0 {
		return 0
	}
	return max((length * 5 / 8).Truncate(time.Millisecond), minEarlyEnd)
}

func duration(conf *types.PartitionDescriptionRecord, key string) (time.Duration, bool, error) {
	value, ok := conf.PartitionParams[key]
	if !ok {
		return 0, false, nil
	}
	d, err := time.ParseDuration(value)
	if err != nil {
		return 0, true, fmt.Errorf("%s: %w", key, err)
	}
	return d, true, nil
}
