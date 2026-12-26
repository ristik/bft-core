// Package steptrace says where the time of one slow step went. A step (handling a proposal, building one, switching epoch, going from a
// certificate to a sent request) times its parts as named phases, and writes one log line with all of them only if it was slow.
//
// It only measures. A Trace belongs to the goroutine that runs the step and takes no lock; every method does nothing on a nil Trace.
package steptrace

import (
	"context"
	"log/slog"
	"time"
)

// Threshold is how long a step must take before it is logged.
const Threshold = 200 * time.Millisecond

// Message is the message of the log line of a slow step.
const Message = "slow step"

// Trace times one step.
type Trace struct {
	step    string
	start   time.Time
	queued  time.Duration
	excused time.Duration
	worked  bool
	names   []string // in the order first entered
	spent   map[string]time.Duration
	open    []openPhase
}

type openPhase struct {
	name  string
	since time.Time
	inner time.Duration // time of the phases entered inside this one
}

// Start begins the trace of a step. arrived is when the input of the step arrived, from which it has been waiting; zero when that is not known.
func Start(step string, arrived time.Time) *Trace {
	t := &Trace{step: step, start: time.Now()}
	if !arrived.IsZero() {
		t.queued = max(0, t.start.Sub(arrived))
	}
	return t
}

var nothing = func() {}

// Phase enters a phase and returns the function that leaves it. A phase entered inside another is not counted in the outer one, so the
// phases never add up to more than the step. A name entered again adds to its earlier time. Leaving a second time does nothing.
func (t *Trace) Phase(name string) func() {
	if t == nil {
		return nothing
	}
	depth := len(t.open)
	t.open = append(t.open, openPhase{name: name, since: time.Now()})
	left := false
	return func() {
		if !left {
			left = true
			t.leave(depth)
		}
	}
}

// leave closes the phases from depth on.
func (t *Trace) leave(depth int) {
	now := time.Now()
	for len(t.open) > depth {
		p := t.open[len(t.open)-1]
		t.open = t.open[:len(t.open)-1]
		took := now.Sub(p.since)
		if t.spent == nil {
			t.spent = make(map[string]time.Duration)
		}
		if _, seen := t.spent[p.name]; !seen {
			t.names = append(t.names, p.name)
		}
		t.spent[p.name] += took - p.inner
		if n := len(t.open); n > 0 {
			t.open[n-1].inner += took
		}
	}
}

// Excuse keeps d of an intended wait (block pacing) from making the step count as slow. The time stays in its phase and in the total.
func (t *Trace) Excuse(d time.Duration) {
	if t != nil && d > 0 {
		t.excused += d
	}
}

// Worked notes that the step had something to do when its turn came, so that the time it was queued counts.
func (t *Trace) Worked() {
	if t != nil {
		t.worked = true
	}
}

// ExcuseQueued keeps the time queued from making the step count as slow, unless the step has Worked: it had nothing to do when its turn
// came (a copy of a message already handled). The time stays in the line of a step that is slow for another reason.
func (t *Trace) ExcuseQueued() {
	if t != nil && !t.worked {
		t.excused += t.queued
	}
}

// Log writes the step's line if it took more than Threshold, the time it was queued included: the total, the time queued, every phase and
// the rest no phase accounts for, in whole milliseconds that add up to the total.
func (t *Trace) Log(ctx context.Context, log *slog.Logger, attrs ...slog.Attr) {
	if t == nil || log == nil {
		return
	}
	t.leave(0)
	total := t.queued + time.Since(t.start)
	if total-t.excused <= Threshold {
		return
	}
	out := append([]slog.Attr{slog.String("step", t.step)}, attrs...)
	rest := total.Milliseconds()
	out = append(out, slog.Int64("totalMs", rest), slog.Int64("queuedMs", t.queued.Milliseconds()))
	rest -= t.queued.Milliseconds()
	for _, name := range t.names {
		ms := t.spent[name].Milliseconds()
		rest -= ms
		out = append(out, slog.Int64(name+"Ms", ms))
	}
	out = append(out, slog.Int64("restMs", rest))
	log.LogAttrs(ctx, slog.LevelInfo, Message, out...)
}

type key struct{}

// With returns a context that carries the trace of the step it is used in.
func With(ctx context.Context, t *Trace) context.Context { return context.WithValue(ctx, key{}, t) }

// From is the trace of ctx's step, nil when it has none.
func From(ctx context.Context) *Trace {
	t, _ := ctx.Value(key{}).(*Trace)
	return t
}

// Is reports whether this is the trace of the named step.
func (t *Trace) Is(step string) bool { return t != nil && t.step == step }
