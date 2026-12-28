package continuity

import (
	"errors"
	"fmt"
	"math"

	"github.com/unicitynetwork/bft-core/core/weightcap"
)

// The governed profile's hard bounds. The legacy Check applies only to its
// original candidate versions.
const (
	MinGovernedSeats = 4
	MaxGovernedSeats = 16
)

type Mode uint8

const (
	Hold Mode = iota
	Routine
	EmergencyRepair
)

type Authority uint8

const (
	ServicePoS Authority = 1 + iota
	Native
	PoA
	Hybrid
)

type Departure uint8

const (
	Retained Departure = iota
	EvidenceExclusion
	BondIneligible
	GovernanceRemoval
	PoorService
	VoluntaryExit
	HigherBid
	AuthorizedRebinding
)

// Classes are certified masks in the acknowledged committee's identity order.
type Classes struct {
	Healthy, Poor, Unmeasured, Silent, PoorVotes, PoorRoot, PoorEVM uint16
}

// Decision is the certified authorization. It contains no observations or bids.
type Decision struct {
	Authority              Authority
	Mode                   Mode
	Classes                Classes
	Reasons                []Departure
	Excluded, DoubleSigned uint16 // O order, independently of service classes
	Capped                 uint16 // S order, derived from principal and voting stake cap
}

var ErrGoverned = errors.New("continuity: invalid governed candidate")

// CappedVotes calculates both the backed units and effective votes. Dividing
// the comparison by four avoids overflow even for a full-width raw total.
func CappedVotes(units []uint64) (raw, votes []uint64, err error) {
	if len(units) < MinGovernedSeats || len(units) > MaxGovernedSeats {
		return nil, nil, ErrCommittee
	}
	var total uint64
	for _, v := range units {
		if v == 0 || total > math.MaxUint64-v {
			return nil, nil, ErrCommittee
		}
		total += v
	}
	raw, total = capped(units)
	divisor := uint64(1)
	if total > weightcap.B {
		divisor = 1 + (total-1)/(weightcap.B-uint64(len(units)))
	}
	votes = make([]uint64, len(raw))
	for i, v := range raw {
		votes[i] = max(1, v/divisor)
	}
	votes, _ = capped(votes)
	return raw, votes, nil
}

func capped(x []uint64) ([]uint64, uint64) {
	lo, hi := uint64(1), uint64(1)
	for _, v := range x {
		hi = max(hi, v)
	}
	for lo < hi {
		mid := lo + (hi-lo)/2 + (hi-lo)%2
		var sum uint64
		for _, v := range x {
			sum += min(v, mid)
		}
		if mid <= sum/4 {
			lo = mid
		} else {
			hi = mid - 1
		}
	}
	out := make([]uint64, len(x))
	var total uint64
	for i, v := range x {
		out[i] = min(v, lo)
		total += out[i]
	}
	return out, total
}

func governedRoster(c []Member) (map[StakingID]Member, uint64, error) {
	if len(c) < MinGovernedSeats || len(c) > MaxGovernedSeats {
		return nil, 0, fmt.Errorf("%w: committee size %d", ErrGoverned, len(c))
	}
	idx, total, err := index(c)
	if err != nil || total > weightcap.B {
		return nil, 0, fmt.Errorf("%w: committee weights", ErrGoverned)
	}
	for _, m := range c {
		if 4*m.Weight > total {
			return nil, 0, fmt.Errorf("%w: vote share", ErrGoverned)
		}
	}
	return idx, total, nil
}

// Each stable identity (including a rebind) costs its old votes and
// contributes the smaller of its old and new votes. Descending budgets use each at most once.
// governedRoster bounds the table to 21846 entries, even for large bonds.
func preservesGroups(old []Member, next map[StakingID]Member, f, nf uint64) bool {
	best := make([]uint64, f+1)
	for _, o := range old {
		n, ok := next[o.ID]
		if !ok {
			continue
		}
		for budget := f; budget >= o.Weight; budget-- {
			best[budget] = max(best[budget], best[budget-o.Weight]+min(o.Weight, n.Weight))
			if best[budget] > nf {
				return false
			}
		}
	}
	return true
}

// CheckGoverned checks the primary and its authorized exact return. The caller
// verifies that K is the complete frozen O (including stake and exposures).
// Consequently overlaps, distance and counts are symmetric and a shrinking
// return has the acknowledged fault allowance and identical weights.
func CheckGoverned(old, next []Member, decision Decision) error {
	oi, w, err := governedRoster(old)
	if err != nil {
		return err
	}
	ni, v, err := governedRoster(next)
	if err != nil {
		return err
	}
	service := decision.Authority == ServicePoS
	if decision.Authority < ServicePoS || decision.Authority > Hybrid || decision.Mode > EmergencyRepair || (!service && decision.Mode != Routine) {
		return fmt.Errorf("%w: authority or mode", ErrGoverned)
	}
	c := decision.Classes
	all := c.Healthy | c.Poor | c.Unmeasured | c.Silent | c.PoorVotes | c.PoorRoot | c.PoorEVM
	if uint32(all)>>len(old) != 0 || (!service && all != 0) || c.Poor != c.PoorVotes|c.PoorRoot|c.PoorEVM ||
		c.Silent & ^c.Poor != 0 || c.Poor&c.Unmeasured != 0 || c.Healthy&(c.Poor|c.Unmeasured) != 0 || len(decision.Reasons) != len(old) {
		return fmt.Errorf("%w: classifications or reasons", ErrGoverned)
	}
	if uint32(decision.Excluded)>>len(old) != 0 || decision.DoubleSigned&^decision.Excluded != 0 || uint32(decision.Capped)>>len(next) != 0 {
		return fmt.Errorf("%w: evidence or cap mask", ErrGoverned)
	}
	var barred uint64

	f, nf := (w-1)/3, (v-1)/3
	var d, a, otherPoor int
	var oo, no, distance, silent, silentNext, priorRisk, risk, lost uint64
	oldMin, mu := w, v
	var poorDeparture, doubleSignSwap, rebind bool
	for i, o := range old {
		oldMin = min(oldMin, o.Weight)
		bit := uint16(1) << i
		if c.Silent&bit != 0 {
			silent += o.Weight
		}
		if (c.Poor|c.Unmeasured)&bit != 0 {
			priorRisk += o.Weight
		}
		n, exists := ni[o.ID]
		reason := decision.Reasons[i]
		if exists && sameBinding(o, n) {
			if reason != Retained {
				return fmt.Errorf("%w: retained authority with departure reason", ErrGoverned)
			}
			oo += o.Weight
			no += n.Weight
			x, y := o.Weight*v, n.Weight*w
			distance += max(x, y) - min(x, y)
			if (c.Poor|c.Unmeasured)&bit != 0 {
				risk += n.Weight
			}
			if c.Silent&bit != 0 {
				silentNext += n.Weight
			}
			if decision.Excluded&bit != 0 {
				if n.Weight > o.Weight {
					return fmt.Errorf("%w: excluded weight", ErrGoverned)
				}
				if (c.Poor|c.Unmeasured)&bit == 0 {
					barred += n.Weight
				}
			}
			if decision.Mode == Hold && o.Weight != n.Weight {
				return fmt.Errorf("%w: hold", ErrGoverned)
			}
			continue
		}
		d++
		if (decision.Excluded&bit != 0) != (reason == EvidenceExclusion) {
			return fmt.Errorf("%w: evidence reason", ErrGoverned)
		}
		if reason == Retained || reason > AuthorizedRebinding || exists != (reason == AuthorizedRebinding) {
			return fmt.Errorf("%w: departure reason does not match authority", ErrGoverned)
		}
		// The contract authenticates a second consecutive silent measurement
		// in Routine and the wait for a replacement on a requested exit.
		// The certified result exposes reasons, silence and proof only.
		if !exists && (reason == VoluntaryExit || c.Silent&bit != 0 ||
			(reason == EvidenceExclusion && decision.DoubleSigned&bit != 0)) {
			lost += o.Weight
		}
		rebind = rebind || exists
		if decision.Authority == Native && reason > GovernanceRemoval {
			return fmt.Errorf("%w: native departure", ErrGoverned)
		}
		// Evidence takes priority in the reason vector, but cannot erase
		// certified poor service for the sole-swap margin test.
		// The authenticated contract output certifies the double-sign
		// predicate when this exception is needed. A bare exclusion
		// without a poor classification cannot take this path.
		if service && reason == EvidenceExclusion && c.Poor&bit != 0 && decision.DoubleSigned&bit != 0 {
			doubleSignSwap = true
		}
		// The certified service state governs the sole-swap exception.
		// A new binding retains the identity and cannot use it.
		poorDeparture = poorDeparture || (!exists && c.Poor&bit != 0)
		if reason == PoorService {
			if !service || c.Poor&bit == 0 {
				return fmt.Errorf("%w: poor service reason", ErrGoverned)
			}
			if c.Silent&bit == 0 {
				otherPoor++
			}
		}
		if (service && reason == HigherBid && c.Healthy&bit == 0) || otherPoor > 1 {
			return fmt.Errorf("%w: departure reason", ErrGoverned)
		}
		if decision.Mode == EmergencyRepair && (c.Silent&bit == 0 || reason > PoorService) {
			return fmt.Errorf("%w: repair departures", ErrGoverned)
		}
	}
	if !preservesGroups(old, ni, f-min(f, lost), nf) {
		return fmt.Errorf("%w: surviving group exceeds fault allowance", ErrGoverned)
	}
	for i, n := range next {
		o, exists := oi[n.ID]
		arrival := !exists || !sameBinding(o, n)
		if !arrival || decision.Capped&(1<<i) == 0 {
			mu = min(mu, n.Weight)
		}
		if arrival {
			a++
			risk += n.Weight
		}
	}
	if a != 0 && risk+barred > nf {
		return fmt.Errorf("%w: retained exclusions and uncertainty", ErrGoverned)
	}
	if silent > f || (decision.Authority == Native && a != 0) {
		return fmt.Errorf("%w: silence or native arrivals", ErrGoverned)
	}
	if 3*oo <= 2*w || 3*no <= 2*v {
		return ErrOverlap
	}
	// Removed and arriving authorities each contribute separately, even a
	// rebind of the same stable identity.
	distance += (w-oo)*v + (v-no)*w
	product := w * v
	switch decision.Mode {
	case Hold:
		if d != 0 || a != 0 || distance != 0 {
			return fmt.Errorf("%w: hold", ErrGoverned)
		}
	case Routine:
		if r := min(len(old), len(next)) / 4; d > r || a > r {
			return fmt.Errorf("%w: routine counts", ErrGoverned)
		}
		if 2*distance > product {
			return ErrWeightDistance
		}
		if service && (d != 0 || a != 0 || distance != 0) && risk > max(mu, nf-mu) {
			// The installed roster must already fail the ordinary reserve.
			spent := priorRisk > oldMin && priorRisk+oldMin > f
			if !(((poorDeparture && spent) || doubleSignSwap) && !rebind && d == 1 && a == 1 && risk <= nf && w*nf+v*priorRisk >= w*risk+v*f) {
				return fmt.Errorf("%w: uncertainty reserve", ErrGoverned)
			}
		}
	case EmergencyRepair:
		if d == 0 || a > d {
			return fmt.Errorf("%w: repair counts", ErrGoverned)
		}
		if 3*distance >= 2*product {
			return ErrWeightDistance
		}
		residual := v * (f - silent)
		if w*nf <= w*silentNext+residual {
			return fmt.Errorf("%w: repair margin", ErrGoverned)
		}
		if w*nf < w*risk+residual {
			return fmt.Errorf("%w: repair uncertainty reserve", ErrGoverned)
		}
	}
	return nil
}

// TowardRange checks only the proposed roster; exact return is judged against the hard protocol range.
func TowardRange(oldSize, newSize, minimum, maximum int) bool {
	distance := func(n int) int { return max(minimum-n, n-maximum, 0) }
	return minimum >= MinGovernedSeats && maximum <= MaxGovernedSeats && minimum <= maximum && (distance(newSize) == 0 || distance(newSize) < distance(oldSize))
}
