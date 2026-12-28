package certification

import (
	"math"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-go-base/types"
)

func TestPaceOf(t *testing.T) {
	const t2 = 18 * time.Second
	longest := time.Duration(math.MaxInt64 / prepareWindowBlocks)
	for name, tc := range map[string]struct {
		length, interval string
		want             Pace
		refused          string
	}{
		"nothing set":         {"", "", Pace{T2: t2}, ""},
		"both set":            {"800ms", "8s", Pace{800 * time.Millisecond, 500 * time.Millisecond, t2, 8 * time.Second, 24 * time.Second}, ""},
		"no interval":         {"1s", "0s", Pace{time.Second, 625 * time.Millisecond, t2, 0, 0}, ""},
		"no whole number":     {"450ms", "1s", Pace{450 * time.Millisecond, 281 * time.Millisecond, t2, time.Second, 3 * time.Second}, ""},
		"shortest early end":  {"100ms", "1s", Pace{100 * time.Millisecond, 100 * time.Millisecond, t2, time.Second, 3 * time.Second}, ""},
		"longest interval":    {"", longest.String(), Pace{T2: t2, BlockInterval: longest, PrepareWindow: prepareWindowBlocks * longest}, ""},
		"interval too long":   {"", (longest + 1).String(), Pace{}, MinCertifiedBlockIntervalParam},
		"negative interval":   {"", "-1s", Pace{}, MinCertifiedBlockIntervalParam},
		"interval no number":  {"", "8", Pace{}, MinCertifiedBlockIntervalParam},
		"zero length":         {"0s", "8s", Pace{}, RootRoundLengthParam},
		"negative length":     {"-1s", "8s", Pace{}, RootRoundLengthParam},
		"length not a number": {"800", "8s", Pace{}, RootRoundLengthParam},
	} {
		t.Run(name, func(t *testing.T) {
			conf := &types.PartitionDescriptionRecord{T2Timeout: t2, PartitionParams: map[string]string{}}
			if tc.length != "" {
				conf.PartitionParams[RootRoundLengthParam] = tc.length
			}
			if tc.interval != "" {
				conf.PartitionParams[MinCertifiedBlockIntervalParam] = tc.interval
			}
			got, err := PaceOf(conf)
			if tc.refused != "" {
				require.ErrorContains(t, err, tc.refused)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.want, got)
		})
	}
}
