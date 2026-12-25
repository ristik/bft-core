package quality

import (
	"fmt"
	"math/bits"
)

// CountedMembers decides whether committee changes may go on although members
// healthy on all duties don't hold a strict majority of the weight. A missed
// root turn may be the fault of the next collector, so it looks for one group
// of collectors within the fault allowance that explains the failures.
//
// The result has bit i for the member at index i, in ascending staking ID
// order. It names the members counted without the first such group. It is zero
// if the healthy members suffice, if no group explains the failures and if
// observations are missing; in the last two cases changes pause.
//
// sum holds this state's own rows. The service classes don't change.
func (s *State) CountedMembers(sum Summary) uint16 {
	a := s.assignment
	n := a.Size()
	l, q, _ := s.profile.limits()
	fault := (a.total - 1) / 3
	healthy, eligible := sum.serving(a)
	weight := a.maskWeights()
	if 2*weight(healthy) > a.total || 2*weight(eligible) <= a.total {
		return 0
	}
	var members [MaxMembers]pastTurns
	for i := range n {
		if eligible&(1<<i) != 0 {
			root := s.turns[i].root
			split := max(0, len(root)-l)
			members[i] = pastTurns{newest: newTurnSet(root[split:]), older: newTurnSet(root[:split])}
		}
	}
	for group := uint32(1); group < 1<<n; group++ {
		b := uint16(group)
		if weight(b) > fault || 2*weight(eligible&^b) <= a.total {
			continue
		}
		var counted uint16
		var inTurns, inMisses, outTurns, outMisses int
		possible := weight(eligible &^ b)
		for rest := eligible &^ b; rest != 0 && 2*possible > a.total; rest &= rest - 1 {
			i := bits.TrailingZeros16(rest)
			ti, mi, to, mo := members[i].split(b, q)
			if !goodDuty(to, to-mo, q) {
				possible -= a.weights[i]
				continue
			}
			counted |= 1 << i
			if healthy&(1<<i) == 0 {
				inTurns, inMisses, outTurns, outMisses = inTurns+ti, inMisses+mi, outTurns+to, outMisses+mo
			}
		}
		// The pooled failure rate inside the group must be at least three
		// times the rate outside it. Each total is at most 1024.
		if 2*possible > a.total && inMisses*outTurns >= 3*outMisses*inTurns {
			return counted
		}
	}
	return 0
}

// The search visits every group once. The mask, its two tables and the turn
// sets are built for 16 members and windows of 64 turns; more must not compile
// instead of taking twice as long with every member.
var _ [16 - MaxMembers]struct{}

// turnSet holds up to 64 turns as bit sets, with the newest turn in bit 0.
// low and high give the turns before any set of collectors 0-7 and 8-15.
type turnSet struct {
	turns, misses uint64
	low, high     [256]uint64
}

func newTurnSet(turns []turn) (t turnSet) {
	for k := range turns {
		bit := uint64(1) << (len(turns) - 1 - k)
		t.turns |= bit
		if !turns[k].success {
			t.misses |= bit
		}
		if c := turns[k].nextCollector; c < 8 {
			t.low[1<<c] |= bit
		} else {
			t.high[1<<(c-8)] |= bit
		}
	}
	for m := 1; m < 256; m++ {
		t.low[m] |= t.low[m&(m-1)] | t.low[m&-m]
		t.high[m] |= t.high[m&(m-1)] | t.high[m&-m]
	}
	return t
}

func (t *turnSet) before(group uint16) uint64 { return t.low[group&0xff] | t.high[group>>8] }

// pastTurns separates the turns that the summary counts from the older ones.
type pastTurns struct{ newest, older turnSet }

// split counts a member's turns and misses in the newest window before the
// group, and its turns and misses before all others. If the latter are fewer
// than minimum, older ones are added, newest first.
func (p *pastTurns) split(group uint16, minimum int) (ti, mi, to, mo int) {
	inside := p.newest.before(group)
	outside := p.newest.turns &^ inside
	ti, mi = bits.OnesCount64(inside), bits.OnesCount64(inside&p.newest.misses)
	to, mo = bits.OnesCount64(outside), bits.OnesCount64(outside&p.newest.misses)
	if to < minimum {
		older := lowestBits(p.older.turns&^p.older.before(group), minimum-to)
		to += bits.OnesCount64(older)
		mo += bits.OnesCount64(older & p.older.misses)
	}
	return ti, mi, to, mo
}

// lowestBits keeps the k lowest set bits of x, or all of them if there are fewer.
func lowestBits(x uint64, k int) uint64 {
	if bits.OnesCount64(x) <= k {
		return x
	}
	low, width := 0, 64 // the bits below low hold at most k of the set bits
	for width > 1 {
		width /= 2
		if bits.OnesCount64(x&(1<<(low+width)-1)) <= k {
			low += width
		}
	}
	return x & (1<<low - 1)
}

// serving returns the members healthy on all three duties, and those that pass
// the vote and EVM tests without a poor root duty. Without a full vote window
// and a majority of collectors with enough samples nobody's votes are
// measured, so both sets are empty.
func (s Summary) serving(a *Assignment) (healthy, eligible uint16) {
	l, q, _ := s.Profile.limits()
	if int(s.Samples) != a.Size()*l || 2*s.CollectorWeight <= a.total {
		return 0, 0
	}
	for i, row := range s.Rows {
		turns, successes := int(row.RootTurns), int(row.RootSuccesses)
		poor := turns-successes >= q && 2*successes <= turns && uint64(row.NextCollectorWeight) > (a.total-1)/3
		if poor || 8*uint32(row.Lower.Num) < 7*uint32(row.Lower.Den) || !goodDuty(int(row.EVMTurns), int(row.EVMSuccesses), q) {
			continue
		}
		eligible |= 1 << i
		if goodDuty(turns, successes, q) {
			healthy |= 1 << i
		}
	}
	return healthy, eligible
}

// validateCounted checks what the rows show: a mask is needed only if the
// healthy members don't suffice, and it names measured members with more than
// half the weight. The group and the turns before it need the full history.
func (s Summary) validateCounted(a *Assignment) error {
	if s.Counted == 0 {
		return nil
	}
	healthy, eligible := s.serving(a)
	weight := a.maskWeights()
	if 2*weight(healthy) > a.total || s.Counted&^eligible != 0 || 2*weight(s.Counted) <= a.total {
		return fmt.Errorf("%w: counted members", ErrBounds)
	}
	return nil
}

// goodDuty requires at least minimum scored turns and success in 7/8 of them.
func goodDuty(turns, successes, minimum int) bool {
	return turns >= minimum && 8*successes >= 7*turns
}

// maskWeights returns the weight of any set of members from two small tables.
func (a *Assignment) maskWeights() func(uint16) uint64 {
	var low, high [256]uint64
	for m := 1; m < 256; m++ {
		for i, w := range a.weights {
			if i < 8 && m&(1<<i) != 0 {
				low[m] += w
			} else if i >= 8 && m&(1<<(i-8)) != 0 {
				high[m] += w
			}
		}
	}
	return func(m uint16) uint64 { return low[m&0xff] + high[m>>8] }
}
