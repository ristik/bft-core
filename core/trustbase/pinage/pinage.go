// Package pinage is the age policy of a pinned trust-base start.
//
// Which time is authenticated. A trust-base entry carries no time, only the root round at which its epoch starts (EpochStart). The only
// committee-signed wall-clock statement is the UnicitySeal of a root round: its Timestamp is proposed by the round's leader, checked by the voting
// members against their own clocks (not behind the parent, not beyond the allowed skew ahead) and signed by a quorum of the epoch's committee. This
// package therefore measures the pin with seals:
//
//   - the pin seal: a seal of the pinned epoch itself (round within the epoch), verified against the pinned entry. Its timestamp is the earliest time
//     the operator can prove for the pin's committee; the age computed from it is a lower bound of the pin's real age (the epoch began at or before
//     that round). It is supplied by the operator (the pin's publisher can ship it with the pin);
//   - the head seal: the first certificate that the node verified after the start, verified again against the store's entry of its epoch. It is the
//     authenticated "now" of the chain, and also bounds the local clock: a seal from the future is an error, not an age.
//
// A file date, a download time or a source's advertised time is never used. Without a pin seal the age is not established: the default policy then
// warns and continues, a configured limit refuses (a limit that cannot be checked is not satisfied). Later profiles that put the frozen record's
// reference time into the entry's StateHash make the pin seal unnecessary.
package pinage

import (
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/unicitynetwork/bft-go-base/types"

	"github.com/unicitynetwork/bft-core/core/trustbase/store"
)

const (
	// DefaultWarnAge is the age from which the default policy warns: the order of the stake lock-up, the reason a pin must not be old.
	DefaultWarnAge = 7 * 24 * time.Hour
	// DefaultMaxClockSkew is how far an authenticated timestamp may lie ahead of the local clock.
	DefaultMaxClockSkew = 2 * time.Minute
)

// Policy is the operator's decision. MaxAge zero means no limit: an old pin is only a warning.
type Policy struct {
	MaxAge    time.Duration // refuse at or above this age (accept strictly below); zero: never refuse for age
	WarnAge   time.Duration // warn at or above this age; zero: DefaultWarnAge
	ClockSkew time.Duration // zero: DefaultMaxClockSkew
}

// Level of an assessment.
type Level int

const (
	OK Level = iota
	Warn
	Refuse
)

func (l Level) String() string { return [...]string{"ok", "warning", "refused"}[l] }

// Assessment is the outcome: Known tells whether an age was established.
type Assessment struct {
	Level   Level
	Known   bool
	Age     time.Duration
	Message string
}

// ErrRefused is the error of a refused start.
var ErrRefused = errors.New("pinage: the pin is refused")

// Assess applies the policy. pinTime and headTime are authenticated seal timestamps in Unix seconds, zero when absent. now is the local clock.
// An authenticated timestamp ahead of now by more than the skew is an error: the local clock or the evidence is wrong, and no age is derived.
func Assess(p Policy, pinTime, headTime uint64, now time.Time) (Assessment, error) {
	if p.WarnAge <= 0 {
		p.WarnAge = DefaultWarnAge
	}
	if p.ClockSkew <= 0 {
		p.ClockSkew = DefaultMaxClockSkew
	}
	limit := uint64(now.Add(p.ClockSkew).Unix()) // #nosec G115 -- a clock after 1970
	for name, t := range map[string]uint64{"pin seal": pinTime, "head seal": headTime} {
		if t > limit {
			return Assessment{}, fmt.Errorf("%w: the %s is dated %s, ahead of the local clock %s by more than %s", ErrRefused, name,
				time.Unix(int64(t), 0).UTC().Format(time.RFC3339), now.UTC().Format(time.RFC3339), p.ClockSkew) // #nosec G115
		}
	}
	if pinTime == 0 {
		a := Assessment{Level: Warn, Message: "the age of the pin cannot be established: no authenticated time exists for a trust-base entry; give --utb-pin-seal (a seal of the pinned epoch)"}
		if p.MaxAge > 0 {
			a.Level = Refuse
			a.Message = fmt.Sprintf("the maximum pin age %s cannot be checked: no pin seal was given (a trust-base entry carries no authenticated time)", p.MaxAge)
		}
		return a, nil
	}
	ref := now
	if h := time.Unix(int64(headTime), 0); headTime != 0 && h.After(ref) { // #nosec G115
		ref = h
	}
	age := ref.Sub(time.Unix(int64(pinTime), 0)) // #nosec G115
	if age < 0 {
		age = 0
	}
	a := Assessment{Known: true, Age: age.Truncate(time.Second)}
	switch {
	case p.MaxAge > 0 && age >= p.MaxAge:
		a.Level, a.Message = Refuse, fmt.Sprintf("the pin is at least %s old, not below the configured maximum %s", a.Age, p.MaxAge)
	case age >= p.WarnAge:
		a.Level, a.Message = Warn, fmt.Sprintf("the pin is at least %s old (warning from %s; an old pin trusts committees whose stake may already be released; "+
			"set --utb-max-pin-age to refuse, or pin a newer entry)", a.Age, p.WarnAge)
	default:
		a.Message = fmt.Sprintf("the pin is at least %s old", a.Age)
	}
	return a, nil
}

// PinSeal verifies a seal as the pin seal: it belongs to the pinned epoch, its round lies within it, and the pinned entry's committee signed it.
// It returns the authenticated timestamp.
func PinSeal(s *utbstore.Store, seal *types.UnicitySeal) (uint64, error) {
	pin, ok := s.Pinned()
	if !ok {
		return 0, errors.New("pinage: the store is not pinned")
	}
	if seal == nil || seal.Epoch != pin.Epoch {
		return 0, fmt.Errorf("pinage: the pin seal must be a seal of the pinned epoch %d", pin.Epoch)
	}
	e, err := s.Entry(pin.Epoch)
	if err != nil {
		return 0, err
	}
	if seal.RootChainRoundNumber < e.EpochStart {
		return 0, fmt.Errorf("pinage: the pin seal's round %d precedes the start %d of epoch %d", seal.RootChainRoundNumber, e.EpochStart, e.Epoch)
	}
	if next, err := s.Entry(pin.Epoch + 1); err == nil && seal.RootChainRoundNumber >= next.EpochStart {
		return 0, fmt.Errorf("pinage: the pin seal's round %d is not within epoch %d (the next starts at %d)", seal.RootChainRoundNumber, e.Epoch, next.EpochStart)
	}
	_, ts, err := s.VerifySeal(seal)
	return ts, err
}

// Gate applies the policy once, at the first verified certificate after the start. Observe is called by the certificate path for every verified seal;
// a seal whose epoch the store does not hold yet (the store is behind) is skipped until one can be checked. A seal the node accepted but the
// store refuses is a conflict between two histories and refuses the start.
type Gate struct {
	Store   *utbstore.Store
	Policy  Policy
	PinTime uint64 // authenticated by PinSeal, zero if none was given
	Now     func() time.Time
	Warn    func(msg string)
	// Refuse is called once with the reason. The caller stops the node.
	Refuse func(err error)

	mu     sync.Mutex
	done   bool
	warned bool
}

// Check runs the policy without a head seal (at start): it can refuse a limit that cannot be checked, or warn.
func (g *Gate) Check() Assessment {
	a, err := Assess(g.Policy, g.PinTime, 0, g.now())
	if err != nil {
		a = Assessment{Level: Refuse, Message: err.Error()}
		g.stop()
		g.refuse(err)
		return a
	}
	if a.Level == Refuse {
		g.stop()
	}
	g.report(a)
	return a
}

func (g *Gate) stop() {
	g.mu.Lock()
	g.done = true
	g.mu.Unlock()
}

func (g *Gate) now() time.Time {
	if g.Now != nil {
		return g.Now()
	}
	return time.Now()
}

func (g *Gate) report(a Assessment) {
	switch a.Level {
	case Refuse:
		g.refuse(fmt.Errorf("%w: %s", ErrRefused, a.Message))
	case Warn:
		g.mu.Lock()
		first := !g.warned
		g.warned = true
		g.mu.Unlock()
		if first && g.Warn != nil {
			g.Warn(a.Message)
		}
	}
}

func (g *Gate) refuse(err error) {
	if g.Refuse != nil {
		g.Refuse(err)
	}
}

// Observe takes a certificate seal the node verified.
func (g *Gate) Observe(seal *types.UnicitySeal) {
	g.mu.Lock()
	if g.done {
		g.mu.Unlock()
		return
	}
	_, ts, err := g.Store.VerifySeal(seal)
	switch {
	case errors.Is(err, utbstore.ErrNotFound), errors.Is(err, utbstore.ErrBelowFloor):
		g.mu.Unlock() // not decidable from this seal: a later certificate may be
		return
	case err != nil:
		g.done = true
		g.mu.Unlock()
		g.refuse(fmt.Errorf("%w: a certificate the node accepted does not verify under the pinned history (%v): conflicting histories", ErrRefused, err))
		return
	}
	g.done = true
	g.mu.Unlock()
	a, err := Assess(g.Policy, g.PinTime, ts, g.now())
	if err != nil {
		g.refuse(err)
		return
	}
	if !a.Known && a.Level == Warn {
		return // reported at the start
	}
	g.report(a)
}
