// Package epochclock holds the four-week mainnet sizing used in boundary tests.
package epochclock

import "time"

const (
	Duration               = 28 * 24 * time.Hour
	RoundsPerDay    uint64 = uint64(24 * time.Hour / time.Second)
	Rounds          uint64 = uint64(Duration / time.Second) // one root round per second
	SecondsPerBlock        = 10
	Blocks                 = Rounds / SecondsPerBlock
)
