package consensus

import (
	"context"
	"log/slog"
	"math"
	"slices"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
)

// A proposal's block time is the clock of its author, so the difference to this root's clock at receipt shows whose clock is off, long
// before the difference reaches MaxClockSkew. Message delay and whole-second times account for one second; the alert rule of
// deploy/testnet/monitoring uses the same threshold. A single large difference can also be a proposal that was held up, by an interrupted
// link for example, so a root is warned only about an offset that two measurements in a row of the same author agree on.
const (
	clockOffsetWarnSeconds = 2
	// clockOffsetLifetime bounds how long a measurement is exported and counted: an author that stops proposing does not stay reported.
	clockOffsetLifetime  = 10 * time.Minute
	clockOffsetWarnEvery = time.Minute
	// clockOffsetAgreement is how far two measurements of a steady offset may differ: whole-second times.
	clockOffsetAgreement = 1
)

type (
	clockOffsets struct {
		now     func() time.Time // measurement age and warning rate only, never a block time
		mu      sync.Mutex
		samples map[string]clockSample
		warned  map[string]time.Time
	}
	clockSample struct {
		seconds int64 // block time minus this root's clock: positive when the author is ahead of this root
		at      time.Time
		// confirmed: beyond the threshold, and so was the measurement before it, by about as much
		confirmed bool
	}
	clockWarning struct {
		own    bool   // this root's clock is the one that differs from most others
		author string // the other root, when own is false
		// seconds is the author's block time minus this root's clock; with own, the median over the roots that differ
		seconds int64
		agreed  int // other roots measured within the threshold
	}
)

var clockOffsetDesc = prometheus.NewDesc("unicity_root_proposal_clock_offset_seconds",
	"Block time of the author's latest proposal minus this root's clock at receipt, in seconds.", []string{"author"}, nil)

func newClockOffsets() *clockOffsets {
	return &clockOffsets{now: time.Now, samples: map[string]clockSample{}, warned: map[string]time.Time{}}
}

// observe records one measurement and returns the warning it calls for, nil when there is none or one of its kind was given recently. Only
// an offset confirmed by the author's previous measurement calls for one. others is the number of committee members besides this root.
func (c *clockOffsets) observe(author string, seconds int64, others int) *clockWarning {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	last, measured := c.samples[author]
	confirmed := measured && now.Sub(last.at) <= clockOffsetLifetime && offsetsAgree(last.seconds, seconds)
	c.samples[author] = clockSample{seconds: seconds, at: now, confirmed: confirmed}
	if !confirmed {
		return nil
	}
	var same []int64 // roots that differ in the same direction as this one
	agreed := 0
	for id, s := range c.samples {
		switch {
		case now.Sub(s.at) > clockOffsetLifetime:
			delete(c.samples, id)
		case !offsetExceeds(s.seconds):
			agreed++
		case s.confirmed && (s.seconds > 0) == (seconds > 0):
			same = append(same, s.seconds)
		}
	}
	w := &clockWarning{author: author, seconds: seconds, agreed: agreed}
	key := author
	// one root alone cannot show that this root is the wrong one
	if len(same) >= 2 && 2*len(same) > others {
		slices.Sort(same)
		w, key = &clockWarning{own: true, seconds: same[len(same)/2], agreed: agreed}, ""
	}
	if last, ok := c.warned[key]; ok && now.Sub(last) < clockOffsetWarnEvery {
		return nil
	}
	c.warned[key] = now
	return w
}

func offsetExceeds(seconds int64) bool {
	return seconds >= clockOffsetWarnSeconds || seconds <= -clockOffsetWarnSeconds
}

// offsetsAgree reports whether two measurements show the same offset beyond the threshold.
func offsetsAgree(a, b int64) bool {
	return offsetExceeds(a) && offsetExceeds(b) && (a > 0) == (b > 0) && a-b <= clockOffsetAgreement && b-a <= clockOffsetAgreement
}

func (c *clockOffsets) Describe(ch chan<- *prometheus.Desc) { ch <- clockOffsetDesc }

func (c *clockOffsets) Collect(ch chan<- prometheus.Metric) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for author, s := range c.samples {
		if c.now().Sub(s.at) <= clockOffsetLifetime {
			ch <- prometheus.MustNewConstMetric(clockOffsetDesc, prometheus.GaugeValue, float64(s.seconds), author)
		}
	}
}

// noteClockOffset measures an authenticated proposal of another root. A block that repeats its parent's time (or takes the earliest time
// its parent allows) says nothing about its author's clock, and neither does a block whose parent time this root cannot tell.
func (x *ConsensusManager) noteClockOffset(ctx context.Context, block *drctypes.BlockData) {
	if x.clockOffsets == nil || block.Author == x.id.String() {
		return
	}
	var earliest uint64
	if parent, err := x.blockStore().Block(block.GetParentRound()); err == nil {
		earliest = parent.EarliestChildTime()
	} else if block.Qc != nil && block.Qc.VoteInfo != nil {
		// a root whose clock is behind refuses proposals and so misses their blocks; the certificate still names the parent's time
		earliest = block.Qc.VoteInfo.Timestamp
	}
	if earliest == 0 || block.Timestamp <= earliest {
		return
	}
	tb := x.trustBase.Load()
	if tb == nil {
		return
	}
	w := x.clockOffsets.observe(block.Author, clockOffset(block.Timestamp, x.safety.now()), len(tb.RootNodes)-1)
	switch {
	case w == nil:
	case w.own:
		x.log.WarnContext(ctx, "this root's own clock is probably wrong: it differs from most other roots; check this host's time synchronisation",
			slog.Int64("rootsMinusOwnClockSeconds", w.seconds), slog.Duration("voteLimit", MaxClockSkew))
	case w.agreed > 0:
		x.log.WarnContext(ctx, "the clock of another root differs from this root's: check that root's time synchronisation",
			slog.String("author", w.author), slog.Int64("authorMinusOwnClockSeconds", w.seconds), slog.Duration("voteLimit", MaxClockSkew))
	default:
		x.log.WarnContext(ctx, "the clock of another root differs from this root's, and no third root has been measured yet to tell which is wrong: check both",
			slog.String("author", w.author), slog.Int64("authorMinusOwnClockSeconds", w.seconds), slog.Duration("voteLimit", MaxClockSkew))
	}
}

// clockOffset is blockTime - now in seconds, saturated: an absurd block time must not wrap around.
func clockOffset(blockTime, now uint64) int64 {
	if blockTime >= now {
		return int64(min(blockTime-now, math.MaxInt32)) // #nosec G115 bounded by min
	}
	return -int64(min(now-blockTime, math.MaxInt32)) // #nosec G115 bounded by min
}
