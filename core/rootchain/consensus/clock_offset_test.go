package consensus

import (
	"context"
	"fmt"
	"log/slog"
	"math"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"
	basetypes "github.com/unicitynetwork/bft-go-base/types"

	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
)

func TestClockOffsetWarnings(t *testing.T) {
	clock := time.Unix(1_700_000_000, 0)
	newOffsets := func() *clockOffsets {
		c := newClockOffsets()
		c.now = func() time.Time { return clock }
		return c
	}

	// a warning takes two measurements in a row of one author
	twice := func(c *clockOffsets, author string, seconds int64, others int) *clockWarning {
		require.Nil(t, c.observe(author, seconds, others), "a single measurement")
		return c.observe(author, seconds, others)
	}

	for _, seconds := range []int64{-1, 0, 1} {
		c := newOffsets()
		for range 3 {
			require.Nil(t, c.observe("a", seconds, 3), "delay and rounding: %d", seconds)
		}
	}
	for _, seconds := range []int64{-2, 2} {
		c := newOffsets()
		require.Equal(t, &clockWarning{author: "a", seconds: seconds}, twice(c, "a", seconds, 3), "nothing to compare with yet")
		require.Nil(t, c.observe("a", seconds, 3), "rate limited")
		clock = clock.Add(clockOffsetWarnEvery)
		require.NotNil(t, c.observe("a", seconds, 3))
	}
	// whole seconds make a steady offset read one apart; anything further apart, or on the other side, starts over
	c := newOffsets()
	require.Nil(t, c.observe("a", 7, 3))
	require.NotNil(t, c.observe("a", 8, 3))
	c = newOffsets()
	require.Nil(t, c.observe("a", 7, 3))
	require.Nil(t, c.observe("a", 4, 3))
	require.Nil(t, c.observe("a", -4, 3))

	// one author differs from the others: it is named
	c = newOffsets()
	require.Nil(t, c.observe("b", 0, 3))
	require.Nil(t, c.observe("c", -1, 3))
	require.Equal(t, &clockWarning{author: "a", seconds: 7, agreed: 2}, twice(c, "a", 7, 3))

	// this root differs from most others, in either direction; the first of them is named before the second has been measured
	for _, sign := range []int64{-1, 1} {
		c = newOffsets()
		require.Equal(t, &clockWarning{author: "a", seconds: 9 * sign}, twice(c, "a", 9*sign, 3))
		require.Equal(t, &clockWarning{own: true, seconds: 10 * sign}, sortedOwn(twice(c, "b", 10*sign, 3), sign))
		require.Nil(t, twice(c, "c", 9*sign, 3), "rate limited as one warning about this root")
	}

	// roots off in opposite directions do not add up to this root being wrong
	c = newOffsets()
	require.NotNil(t, twice(c, "a", 9, 3))
	require.False(t, twice(c, "b", -9, 3).own)

	// two differing roots of seven are not most of them, and with a single other root nothing tells which is wrong
	c = newOffsets()
	require.NotNil(t, twice(c, "a", 9, 6))
	require.False(t, twice(c, "b", 9, 6).own)
	require.False(t, twice(newOffsets(), "a", 9, 1).own)

	// old measurements are neither exported, counted nor confirmed
	c = newOffsets()
	require.NotNil(t, twice(c, "a", 9, 3))
	require.Len(t, collectOffsets(c), 1)
	clock = clock.Add(clockOffsetLifetime + time.Second)
	require.Empty(t, collectOffsets(c))
	require.Nil(t, c.observe("a", 9, 3))
	require.False(t, twice(c, "b", 9, 3).own)
}

// After a 4 s interruption of this root's link the held up proposals of every other root arrive late at once and look like a slow clock here.
// The next ones are on time again, so nothing is said.
func TestClockOffsetsIgnoreANetworkInterruption(t *testing.T) {
	c := newClockOffsets()
	for _, author := range []string{"a", "b", "c"} {
		require.Nil(t, c.observe(author, 0, 3))
	}
	for i, author := range []string{"a", "b", "c", "a", "b", "c"} {
		late := []int64{-4, -4, -3, -2, -1, -1}[i]
		require.Nil(t, c.observe(author, late, 3), "%s delayed %d s", author, -late)
	}
}

// the median of two values is the upper one; make the expectation independent of the direction
func sortedOwn(w *clockWarning, sign int64) *clockWarning {
	if w != nil && w.own && (w.seconds == 9*sign || w.seconds == 10*sign) {
		w.seconds = 10 * sign
	}
	return w
}

func collectOffsets(c *clockOffsets) []prometheus.Metric {
	ch := make(chan prometheus.Metric, 16)
	c.Collect(ch)
	close(ch)
	var out []prometheus.Metric
	for m := range ch {
		out = append(out, m)
	}
	return out
}

func TestClockOffsetSaturates(t *testing.T) {
	require.EqualValues(t, math.MaxInt32, clockOffset(math.MaxUint64, 0))
	require.EqualValues(t, -math.MaxInt32, clockOffset(0, math.MaxUint64))
	require.EqualValues(t, -3, clockOffset(97, 100))
}

func TestClockOffsetAlertUsesTheSameThreshold(t *testing.T) {
	b, err := os.ReadFile("../../../deploy/testnet/monitoring/validator-alerts.yml")
	require.NoError(t, err)
	require.Contains(t, string(b), fmt.Sprintf("unicity_root_proposal_clock_offset_seconds >= %d or unicity_root_proposal_clock_offset_seconds <= -%d",
		clockOffsetWarnSeconds, clockOffsetWarnSeconds))
}

type lockedBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// A proposal that reaches a root through onProposalMsg is measured against that root's voting clock, whether or not it is then refused.
func TestProposalClockOffsetIsMeasured(t *testing.T) {
	for _, tc := range []struct {
		name string
		skew int64 // the receiver's clock minus the proposer's
	}{
		{"delayed by a slow link and rounding", 1},
		{"receiver behind", -30},
		{"receiver ahead", 30},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newAnchorCluster(t)
			// block times are whole seconds and the first block of the epoch may be a second ahead: wait until the next one is later than it
			time.Sleep(2100 * time.Millisecond)
			proposal := c.advance()
			var receiver *anchorReplica
			for id, r := range c.replicas {
				if id.String() != proposal.Block.Author {
					receiver = r
					break
				}
			}
			logs := &lockedBuffer{}
			receiver.manager.log = slog.New(slog.NewTextHandler(logs, nil))
			receiver.manager.safety.now = func() uint64 { return uint64(int64(proposal.Block.Timestamp) + tc.skew) }
			err := receiver.manager.onProposalMsg(context.Background(), proposal)
			if tc.skew < -int64(drctypes.MaxClockSkewSeconds) {
				require.ErrorIs(t, err, ErrTimestampTooFarAhead)
			} else {
				require.NoError(t, err)
			}
			sample, ok := receiver.manager.clockOffsets.samples[proposal.Block.Author]
			require.True(t, ok)
			require.Equal(t, -tc.skew, sample.seconds)
			require.NotContains(t, logs.String(), "clock of another root", "one measurement is not yet a warning")
			receiver.manager.noteClockOffset(context.Background(), proposal.Block)
			require.Equal(t, tc.skew != 1, strings.Contains(logs.String(), "clock of another root differs"), logs.String())
		})
	}

	t.Run("a repeated parent time says nothing", func(t *testing.T) {
		c := newAnchorCluster(t)
		proposal := c.advance()
		for id, r := range c.replicas {
			if id.String() == proposal.Block.Author {
				continue
			}
			parent, err := r.manager.blockStore().Block(proposal.Block.GetParentRound())
			require.NoError(t, err)
			block := *proposal.Block
			block.Timestamp = parent.EarliestChildTime()
			r.manager.safety.now = func() uint64 { return block.Timestamp + 3 }
			// the rounds so far may have been measured, when they crossed a second
			clear(r.manager.clockOffsets.samples)
			r.manager.noteClockOffset(context.Background(), &block)
			require.Empty(t, r.manager.clockOffsets.samples)
			block.Timestamp++
			r.manager.noteClockOffset(context.Background(), &block)
			require.Len(t, r.manager.clockOffsets.samples, 1)
			return
		}
	})
}

// A root whose clock is behind refuses to vote. Once the clock is corrected it recovers and votes again, without a restart.
func TestRootWithSlowClockRecoversAfterCorrection(t *testing.T) {
	c := newAnchorCluster(t)
	var lag *anchorReplica
	for _, r := range c.replicas {
		if r.manager.id.String() != c.proposals[0].Block.Author {
			lag = r
			break
		}
	}
	var behind atomic.Uint64
	behind.Store(60)
	lag.manager.safety.now = func() uint64 { return basetypes.NewTimestamp() - behind.Load() }
	logs := &lockedBuffer{}
	lag.manager.log = slog.New(slog.NewTextHandler(logs, nil))

	net := newSkewedNet(t)
	var lagVotes atomic.Int64
	net.setFilter(func(from, _ peer.ID, msg any) bool {
		if _, vote := msg.(*abdrc.VoteMsg); vote && from == lag.manager.id {
			lagVotes.Add(1)
		}
		return false
	})
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	for _, r := range c.replicas {
		m := r.manager
		m.net = net.connect(m.id)
		wg.Add(2)
		go func() { defer wg.Done(); _ = m.sendCertificates(ctx) }()
		go func() { defer wg.Done(); _ = m.loop(ctx) }()
	}
	defer func() {
		cancel()
		wg.Wait()
	}()
	for _, r := range c.replicas {
		require.NoError(t, lag.manager.net.Send(ctx, c.proposals[0], r.manager.id))
	}
	others := func() uint64 {
		var top uint64
		for _, r := range c.replicas {
			if r != lag {
				top = max(top, r.manager.blockStore().CommittedRound())
			}
		}
		return top
	}
	// the three other roots are a quorum and go on committing, in more than one second of certified time
	start := others()
	since := time.Now()
	require.Eventually(t, func() bool { return others() > start+3 && time.Since(since) > 3*time.Second }, time.Minute, 50*time.Millisecond)
	require.Zero(t, lagVotes.Load(), "a root 60 s behind signs no vote for a proposal")
	require.Eventually(t, func() bool { return strings.Contains(logs.String(), "own clock is probably wrong") }, time.Minute, 50*time.Millisecond, "the slow root is told")

	behind.Store(0)
	require.Eventually(t, func() bool {
		return lagVotes.Load() > 0 && !lag.manager.recovery.InRecovery() && lag.manager.blockStore().CommittedRound() >= others()-2
	},
		time.Minute, 50*time.Millisecond, "the root recovers by itself")
}
