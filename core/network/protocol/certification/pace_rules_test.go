package certification

import (
	"math"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func pace(t *testing.T, rootRound, earlyEnd, blockInterval, t2 uint64) Pace {
	t.Helper()
	p, err := PaceOfMillis(rootRound, earlyEnd, blockInterval, t2)
	require.NoError(t, err)
	return p
}

// The shared vectors (evm/registry/schema/gen_pace.go) hold the exact bounds. These tests compare the rules with a second reading of them and
// check what a table of cases can't.
func TestPaceRulesInWholeNumbers(t *testing.T) {
	// times two, so that half of an odd T2 stays exact
	fits := func(interval, shardT2, rootT2, earlyEnd uint64) bool {
		wait := min(max(shardT2, 400), 10_000)
		return interval*10_000+interval+40_000*earlyEnd+10_000_000 <= rootT2*10_000 && 2*interval+wait+4*earlyEnd <= 2*rootT2
	}
	holds := func(r, e, i, t2 uint64) bool {
		return e >= 100 && e <= r && 2*r < 3000 && i >= 1000 && i%1000 == 0 && fits(i, t2, t2, e) && 3*i <= 120*r
	}
	type values struct{ r, e, i, t2 uint64 }
	var valid []values
	for _, r := range []uint64{99, 100, 101, 250, 800, 1499, 1500} {
		for _, e := range []uint64{99, 100, 101, 250, 500, 800, 1499} {
			for _, i := range []uint64{0, 999, 1000, 1001, 2000, 4000, 8000, 10_000, 11_000, 12_000, 30_000, 32_000, 33_000, 59_000, 60_000} {
				// around the least T2 of either rule
				for _, base := range []uint64{i + i/10_000 + 4*e + 1000, 2 * (i + 2*e), i + 5000 + 2*e} {
					for t2 := max(base, 2) - 2; t2 <= base+2; t2++ {
						p := pace(t, r, e, i, t2)
						require.Equal(t, holds(r, e, i, t2), p.Check() == nil, "%d %d %d %d", r, e, i, t2)
						if i != 0 {
							require.Equal(t, fits(i, t2, t2, e), p.CheckShard(p.BlockInterval, p.T2) == nil, "%d %d %d", e, i, t2)
						}
						if p.Check() == nil {
							valid = append(valid, values{r, e, i, t2})
						}
					}
				}
			}
		}
	}
	require.Greater(t, len(valid), 500)
	steps := 0
	for n, a := range valid {
		for m := n % 7; m < len(valid); m += 7 {
			b := valid[m]
			want := fits(a.i, a.t2, b.t2, b.e) && fits(b.i, b.t2, a.t2, a.e) && a.i <= 3*b.i && b.i <= 3*a.i
			from, to := pace(t, a.r, a.e, a.i, a.t2), pace(t, b.r, b.e, b.i, b.t2)
			there, back := to.CheckStep(from), from.CheckStep(to)
			if want != (there == nil) || want != (back == nil) {
				t.Fatalf("%v to %v: want %t, got %v and back %v", a, b, want, there, back)
			}
			if want {
				steps++
			}
		}
	}
	require.NotZero(t, steps)
}

func TestPaceRulesOutOfRange(t *testing.T) {
	for n := range 4 {
		v := [4]uint64{800, 500, 10_000, 18_000}
		for _, large := range []uint64{maxPaceMillis + 1, math.MaxInt64, math.MaxUint64} {
			v[n] = large
			_, err := PaceOfMillis(v[0], v[1], v[2], v[3])
			require.Equal(t, PaceRange, BrokenPaceRule(err))
		}
	}
	largest := pace(t, maxPaceMillis, maxPaceMillis, maxPaceMillis, maxPaceMillis)
	require.Positive(t, largest.PrepareWindow)
	require.Error(t, largest.Check())

	good := pace(t, 800, 500, 10_000, 18_000)
	require.NoError(t, good.Check())
	require.Equal(t, 30*time.Second, good.PrepareWindow)
	for _, change := range []func(*Pace){
		func(p *Pace) { p.T2 += time.Microsecond },
		func(p *Pace) { p.EarlyEnd -= time.Nanosecond },
		func(p *Pace) { p.T2 = -time.Second },
		func(p *Pace) { p.T2 = math.MaxInt64 },
	} {
		p := good
		change(&p)
		require.Equal(t, PaceRange, BrokenPaceRule(p.Check()))
		require.Equal(t, PaceRange, BrokenPaceRule(p.CheckStep(good)))
		require.Equal(t, PaceRange, BrokenPaceRule(good.CheckStep(p)))
	}

	// a shard configuration holds any duration
	require.NoError(t, good.CheckShard(time.Second, math.MaxInt64))
	require.NoError(t, good.CheckShard(0, 0))
	for _, interval := range []time.Duration{-1, math.MaxInt64, math.MaxInt64 - 3*time.Second - 1} {
		require.Equal(t, PaceShard, BrokenPaceRule(good.CheckShard(interval, math.MaxInt64)), interval)
	}
}

// Another shard can fit the early end in force and not the next one, although the step itself is permitted.
func TestAShardThatFitsOnlyOneOfTwoRecords(t *testing.T) {
	current, next := pace(t, 800, 500, 10_000, 18_000), pace(t, 800, 600, 10_000, 18_000)
	require.NoError(t, next.CheckStep(current))
	require.NoError(t, current.CheckShard(time.Second, 4001*time.Millisecond))
	require.Equal(t, PaceShard, BrokenPaceRule(next.CheckShard(time.Second, 4001*time.Millisecond)))
	require.NoError(t, next.CheckShard(time.Second, 4401*time.Millisecond))
}
