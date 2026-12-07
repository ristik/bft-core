package certification

import (
	"fmt"
	"time"

	"github.com/unicitynetwork/bft-go-base/types"
)

// MinCertifiedBlockIntervalParam is a Go duration in the shard configuration's partition parameters.
const MinCertifiedBlockIntervalParam = "min_certified_block_interval"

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
