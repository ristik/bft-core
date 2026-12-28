package backoff

import "testing"

// The end of a Prepare and of the pause after it need rounds and certified time. Neither can wrap.
func TestPrepareDeadAfterCooldownNeedsRoundsAndTime(t *testing.T) {
	const start = 1_000
	prepared := ControlState{Kind: CtlPrepared, Attempt: 3, OrderedRound: 100, OrderedTime: start, PrepareFreezeRounds: 30}
	untimed := prepared
	untimed.OrderedTime = 0
	last := prepared
	last.Attempt = ^uint64(0)
	for _, tc := range []struct {
		name string
		c    ControlState
		m    Moment
		dead bool
	}{
		{"both passed", prepared, Moment{161, start + 48, 24}, true},
		{"one round short", prepared, Moment{160, start + 48, 24}, false},
		{"one second short", prepared, Moment{161, start + 47, 24}, false},
		{"a parent older than the Prepare", prepared, Moment{161, start - 1, 0}, false},
		{"no interval configured", prepared, Moment{161, start, 0}, true},
		{"the window is not known", prepared, Moment{^uint64(0), ^uint64(0), Undecided}, false},
		{"twice the window exceeds 64 bits", prepared, Moment{161, ^uint64(0), 1 << 63}, false},
		{"no recorded time", untimed, Moment{161, 0, 24}, true},
		{"no recorded time, one round short", untimed, Moment{160, ^uint64(0), 24}, false},
	} {
		if got := tc.c.PrepareDeadAfterCooldown(tc.m); got != tc.dead {
			t.Errorf("%s: dead = %t", tc.name, got)
		}
		k, ok, err := PlannableAttempt(tc.c, tc.m)
		if err != nil || ok != tc.dead || (ok && k != 4) {
			t.Errorf("%s: attempt %d, %t, %v", tc.name, k, ok, err)
		}
		if _, _, err := PlannableAttempt(last, tc.m); tc.c.OrderedTime != 0 && (err != nil) != tc.dead {
			t.Errorf("%s: the last attempt: %v", tc.name, err)
		}
	}
}
