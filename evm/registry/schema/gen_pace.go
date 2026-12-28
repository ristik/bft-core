package vrschema

import (
	"fmt"
	"time"

	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
)

// genPace states the relations between the changeable timing values with every bound on both sides. The expectations are written by hand.
func genPace() ([]Vector, error) {
	b := &vb{}
	type values [4]uint64 // root round, early end, EVM block interval, T2 in ms
	input := func(v values) map[string]any {
		return map[string]any{"rootRound": Dec(v[0]), "earlyEnd": Dec(v[1]), "blockInterval": Dec(v[2]), "t2": Dec(v[3])}
	}
	text := func(v values) string { return fmt.Sprintf("%d/%d/%d/%d", v[0], v[1], v[2], v[3]) }
	check := func(v values) certification.PaceRule {
		p, err := certification.PaceOfMillis(v[0], v[1], v[2], v[3])
		if err == nil {
			err = p.Check()
		}
		return certification.BrokenPaceRule(err)
	}
	const (
		holds    = certification.PaceHolds
		round    = certification.PaceRound
		interval = certification.PaceInterval
		signing  = certification.PaceSigning
		follower = certification.PaceFollower
		window   = certification.PaceWindow
		shard    = certification.PaceShard
		step     = certification.PaceStep
		outside  = certification.PaceRange
	)
	const limit = 1 << 31
	for _, c := range []struct {
		v    values
		want certification.PaceRule
	}{
		{values{800, 500, 10_000, 18_000}, holds}, {values{800, 500, 1000, 5000}, holds}, {values{800, 500, 8000, 14_000}, holds},
		// early end and root round
		{values{800, 100, 10_000, 18_000}, holds}, {values{800, 99, 10_000, 18_000}, round}, {values{800, 0, 10_000, 18_000}, round},
		{values{800, 800, 10_000, 18_000}, holds}, {values{800, 801, 10_000, 18_000}, round},
		{values{1499, 500, 10_000, 18_000}, holds}, {values{1500, 500, 10_000, 18_000}, round}, {values{1499, 1499, 10_000, 18_000}, holds},
		{values{100, 100, 1000, 5000}, holds}, {values{0, 0, 1000, 5000}, round},
		// whole seconds
		{values{800, 500, 0, 5000}, interval}, {values{800, 500, 999, 5000}, interval}, {values{800, 500, 1001, 5000}, interval},
		{values{800, 500, 1500, 5000}, interval}, {values{800, 500, 9999, 18_000}, interval},
		// signing: it decides at blocks of 1 s, where the clock margin rounds up to 1 ms
		{values{800, 500, 1000, 4001}, holds}, {values{800, 500, 1000, 4000}, signing}, {values{800, 100, 1000, 2401}, holds}, {values{800, 100, 1000, 2400}, signing},
		{values{100, 100, 1000, 2401}, holds}, {values{800, 500, 1000, 0}, signing}, {values{1499, 1499, 1000, 7997}, holds}, {values{1499, 1499, 1000, 7996}, signing},
		{values{800, 500, 10_000, 13_000}, signing}, {values{800, 500, 10_000, 13_001}, follower}, {values{800, 500, 11_000, 14_001}, signing}, {values{800, 500, 11_000, 14_002}, follower},
		// a silent leader: half of T2, not rounded down, or 5 s
		{values{800, 500, 2000, 6000}, holds}, {values{800, 500, 2000, 5999}, follower}, {values{800, 500, 4000, 10_000}, holds}, {values{800, 500, 4000, 9999}, follower},
		{values{800, 500, 5000, 11_000}, holds}, {values{800, 500, 5000, 10_999}, follower}, {values{800, 500, 10_000, 16_000}, holds}, {values{800, 500, 10_000, 15_999}, follower},
		{values{800, 500, 12_000, 18_000}, holds}, {values{800, 500, 13_000, 18_000}, follower}, {values{800, 501, 12_000, 18_000}, follower},
		// the Prepare window of 120 rounds
		{values{800, 500, 32_000, 38_000}, holds}, {values{800, 500, 33_000, 39_000}, window}, {values{250, 250, 10_000, 18_000}, holds}, {values{249, 249, 10_000, 18_000}, window},
		{values{100, 100, 4000, 18_000}, holds}, {values{100, 100, 5000, 18_000}, window}, {values{1499, 500, 59_000, 65_000}, holds}, {values{1499, 500, 60_000, 66_000}, window},
		// range
		{values{800, 500, 10_000, limit - 1}, holds}, {values{800, 500, 10_000, limit}, outside}, {values{limit - 1, 500, 10_000, 18_000}, round}, {values{limit, 500, 10_000, 18_000}, outside},
		{values{800, limit - 1, 10_000, 18_000}, round}, {values{800, limit, 10_000, 18_000}, outside}, {values{800, 500, 2_147_483_000, limit - 1}, signing}, {values{800, 500, 2_147_000_000, limit - 1}, window},
		{values{800, 500, limit, limit - 1}, outside}, {values{^uint64(0), ^uint64(0), ^uint64(0), ^uint64(0)}, outside}, {values{800, 500, 10_000, ^uint64(0)}, outside},
	} {
		if got := check(c.v); got != c.want {
			b.fail("pace %s breaks rule %d, not %d", text(c.v), got, c.want)
		}
		b.add(text(c.v), "pace.check", input(c.v), map[string]any{"broken": c.want})
	}

	// an own shard configuration under an early end: interval and T2 of the shard
	for _, c := range []struct {
		earlyEnd, interval, t2 uint64
		want                   certification.PaceRule
	}{
		{500, 0, 0, holds}, {500, 1000, 4001, holds}, {500, 1000, 4000, shard}, {400, 1000, 3601, holds}, {400, 1000, 3600, shard}, {600, 1000, 4001, shard}, {600, 1000, 4401, holds},
		{500, 1500, 5000, holds}, {500, 1500, 4999, shard}, {500, 1, 3002, holds}, {500, 1, 3001, shard}, {100, 200, 1601, holds}, {100, 200, 1600, shard}, {500, 60_000, 66_000, holds}, {500, 60_000, 65_999, shard},
	} {
		p, err := certification.PaceOfMillis(800, c.earlyEnd, 10_000, 18_000)
		if err == nil {
			err = p.CheckShard(time.Duration(c.interval)*time.Millisecond, time.Duration(c.t2)*time.Millisecond) // #nosec G115 -- constants above
		}
		if got := certification.BrokenPaceRule(err); got != c.want {
			b.fail("shard %d/%d with early end %d breaks rule %d, not %d", c.interval, c.t2, c.earlyEnd, got, c.want)
		}
		b.add(fmt.Sprintf("early end %d, shard %d/%d", c.earlyEnd, c.interval, c.t2), "pace.shard",
			map[string]any{"earlyEnd": Dec(c.earlyEnd), "blockInterval": Dec(c.interval), "t2": Dec(c.t2)}, map[string]any{"broken": c.want})
	}

	first := values{800, 500, 10_000, 18_000}
	for _, c := range []struct {
		from, to values
		want     certification.PaceRule // the same in both directions
	}{
		{first, first, holds},
		// T2 alone
		{first, values{800, 500, 10_000, 16_000}, holds}, {first, values{800, 500, 10_000, 15_999}, follower}, {first, values{800, 500, 10_000, limit - 1}, holds},
		// the interval alone: a factor of three, and T2 above it
		{first, values{800, 500, 4000, 18_000}, holds}, {first, values{800, 500, 3000, 18_000}, step}, {first, values{800, 500, 12_000, 18_000}, holds}, {first, values{800, 500, 13_000, 18_000}, follower},
		{values{800, 500, 1000, 18_000}, values{800, 500, 3000, 18_000}, holds}, {values{800, 500, 1000, 18_000}, values{800, 500, 4000, 18_000}, step},
		{values{800, 500, 10_000, 36_000}, values{800, 500, 30_000, 36_000}, holds}, {values{800, 500, 10_000, 38_000}, values{800, 500, 31_000, 38_000}, step},
		// a longer interval and T2 at once: the roots would keep the old T2 for the new interval
		{first, values{800, 500, 13_000, 19_000}, step}, {values{800, 500, 10_000, 19_000}, values{800, 500, 13_000, 19_000}, holds},
		// the early end alone
		{first, values{800, 100, 10_000, 18_000}, holds}, {first, values{800, 800, 10_000, 18_000}, holds}, {first, values{800, 99, 10_000, 18_000}, round},
		// the round length, alone and with the early end
		{first, values{500, 500, 10_000, 18_000}, holds}, {first, values{499, 500, 10_000, 18_000}, round}, {first, values{1499, 500, 10_000, 18_000}, holds}, {first, values{1500, 500, 10_000, 18_000}, round},
		{first, values{250, 250, 10_000, 18_000}, holds}, {first, values{249, 249, 10_000, 18_000}, window},
		// five steps to blocks of 1 s, and one millisecond less where it is the step that refuses
		{first, values{800, 500, 4000, 16_000}, holds}, {first, values{800, 500, 4000, 15_999}, step}, {values{800, 500, 4000, 16_000}, values{800, 500, 2000, 10_000}, holds},
		{values{800, 500, 4000, 16_000}, values{800, 500, 2000, 9999}, step}, {values{800, 500, 2000, 10_000}, values{800, 500, 1000, 8000}, holds}, {values{800, 500, 2000, 10_000}, values{800, 500, 1000, 7999}, step},
		{values{800, 500, 1000, 8000}, values{800, 500, 1000, 6000}, holds}, {values{800, 500, 1000, 8000}, values{800, 500, 1000, 5999}, step},
		{values{800, 500, 1000, 6000}, values{800, 500, 1000, 5000}, holds}, {values{800, 500, 1000, 6000}, values{800, 500, 1000, 4999}, step}, {first, values{800, 500, 1000, 5000}, step},
		// half of an odd T2 is not rounded down: 1,000 + 2,250.5 + 1,000
		{values{800, 500, 1000, 4501}, values{800, 500, 1000, 4251}, holds}, {values{800, 500, 1000, 4501}, values{800, 500, 1000, 4250}, step},
		// each T2 goes with the early end of its own side
		{values{1000, 1000, 1000, 7000}, values{1000, 100, 2000, 4701}, step}, {values{1000, 1000, 1000, 7001}, values{1000, 100, 2000, 4701}, holds}, // signing alone decides
		{values{800, 500, 10_000, 16_000}, values{800, 600, 10_000, 16_200}, holds},
		{values{800, 500, 1000, 4001}, values{800, 100, 1000, 3201}, holds}, {values{800, 500, 1000, 4001}, values{800, 100, 1000, 3200}, step},
		{first, values{800, 500, 10_000, limit}, outside},
	} {
		for _, d := range [][2]values{{c.from, c.to}, {c.to, c.from}} {
			var got certification.PaceRule
			from, err := certification.PaceOfMillis(d[0][0], d[0][1], d[0][2], d[0][3])
			if err == nil {
				var to certification.Pace
				if to, err = certification.PaceOfMillis(d[1][0], d[1][1], d[1][2], d[1][3]); err == nil {
					err = to.CheckStep(from)
				}
			}
			if got = certification.BrokenPaceRule(err); got != c.want {
				b.fail("step %s to %s breaks rule %d, not %d", text(d[0]), text(d[1]), got, c.want)
			}
			b.add(text(d[0])+" to "+text(d[1]), "pace.step", map[string]any{"from": input(d[0]), "to": input(d[1])}, map[string]any{"broken": c.want})
			if c.from == c.to {
				break
			}
		}
	}
	return b.out, b.err
}
