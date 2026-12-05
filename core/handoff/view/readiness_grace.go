package handoffview

import (
	"time"

	"github.com/unicitynetwork/bft-core/core/epoch/format"
)

const (
	TestnetReadinessGrace   = 10 * time.Second
	LongEpochReadinessGrace = 120 * time.Second
)

// ReadinessGraceForCadence selects one of the proposer delays from the
// registry genesis election cadence.
func ReadinessGraceForCadence(seconds uint64) time.Duration {
	const oneDaySeconds = 24 * 60 * 60
	if seconds >= oneDaySeconds {
		return LongEpochReadinessGrace
	}
	return TestnetReadinessGrace
}

// ReadinessGrace is the local proposer clock for one intent. The zero value
// starts fresh after a restart. Callers serialize access.
type ReadinessGrace struct {
	first map[q3format.ReceiptContext]time.Time
}

// MayPropose records the first verified sufficient set and reports whether a
// proposal may proceed under local policy. Call it after signature, readiness
// quorum and successor support verification. The separate K support gate
// still has to pass when proposing.
func (g *ReadinessGrace) MayPropose(ctx q3format.ReceiptContext, at time.Time, wait time.Duration, weights q3format.ReadinessResult) bool {
	if weights.Root.Threshold == 0 || weights.Root.Signed < weights.Root.Threshold {
		return false
	}
	for _, shard := range weights.Shards {
		if shard.Threshold == 0 || shard.Signed < shard.Threshold {
			return false
		}
	}
	first, ok := g.first[ctx]
	if !ok {
		if g.first == nil {
			g.first = make(map[q3format.ReceiptContext]time.Time)
		}
		g.first[ctx] = at
		first = at
	}
	return weights.Root.Signed == weights.Root.Total || at.Sub(first) >= wait
}
