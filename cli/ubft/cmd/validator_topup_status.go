package cmd

import (
	"fmt"
	"math/big"

	"github.com/ethereum/go-ethereum/common"
	"github.com/unicitynetwork/bft-core/core/continuity"
	"github.com/unicitynetwork/bft-core/evm/registry/client"
)

// A nil seat means the identity is absent. A failed result read is distinct
// from that and from a seat whose principal is zero.
type validatorStake struct {
	ResultID      *common.Hash                `json:"resultId,omitempty"`
	OutputState   string                      `json:"outputState,omitempty"`
	Live          string                      `json:"live"`
	Reserved      *vrclient.QualityStatusSeat `json:"reserved"`
	ReservedKnown bool                        `json:"reservedKnown"`
	Installed     *vrclient.QualityStatusSeat `json:"installed"`
	Reason        string                      `json:"reason"`
}

func identityStake(q *vrclient.QualityOverview, id uint64) *validatorStake {
	s := &validatorStake{Live: "unknown", ReservedKnown: true}
	if o := q.IdentityOffer; o != nil {
		s.Live = o.Principal
	}
	for i := range q.Seats {
		if q.Seats[i].ID == id {
			s.Installed = &q.Seats[i]
			break
		}
	}
	return s
}

func stakeText(seat *vrclient.QualityStatusSeat, known bool) string {
	if !known {
		return "unknown"
	}
	if seat == nil {
		return "none"
	}
	return fmt.Sprintf("%s (weight %d, generation %d)", seat.Principal, seat.Weight, seat.Generation)
}

// A committee-wide assessment cannot by itself explain an individual vote.
func (s *validatorStake) reason(q *vrclient.QualityOverview, pending bool) string {
	open := s.ResultID != nil
	o := q.IdentityOffer
	if s.OutputState == "Rejected" || s.OutputState == "Invalidated" {
		return "output " + s.OutputState + ", installation of the reserved stake is uncertain"
	}
	if o == nil || !s.ReservedKnown {
		return "unknown"
	}
	if pending {
		return "handoff pending at the epoch boundary"
	}
	if o.ExitPending {
		if a := q.LastAssessment; !open && s.Installed != nil && a != nil && !a.Historical && a.Mode == "Routine" && a.Reason == 3 {
			// the election may be older than the request, so the text does not claim that it refused this exit
			return "exit pending, the last election found no feasible change: an exit may have to wait until another validator takes the place. " +
				"Keep the validator running, the stake stays locked until then"
		}
		return "exit pending"
	}
	if !o.EligibleAt(q.Now.Progress, q.Now.UCTime) {
		return fmt.Sprintf("service wait until progress %s and UC time %s", o.EligibleProgress, o.EligibleTime)
	}
	if !o.Applied {
		return "incomplete application"
	}
	if o.DeferNext {
		return "deferred for the next assessment"
	}
	if !o.Eligible {
		return "unlisted, reason unknown"
	}
	seat := s.Installed
	if open {
		seat = s.Reserved
		if seat == nil {
			return "absent from the open result, reason unknown"
		}
		if seat.Generation != o.Generation || seat.Principal != s.Live {
			return "snapshot already taken, only the reserved stake can enter this handoff"
		}
	}
	if seat != nil && seat.Generation != o.Generation {
		return "unknown"
	}
	live, ok := new(big.Int).SetString(s.Live, 10)
	unit, uok := new(big.Int).SetString(q.BondUnit, 10)
	ceiling, cok := new(big.Int).SetString(q.MaxVotingStake, 10)
	if !ok || !uok || !cok || unit.Sign() <= 0 || ceiling.Sign() <= 0 {
		return "unknown"
	}
	if seat != nil {
		raw := new(big.Int).SetUint64(seat.RawWeight)
		if open && (s.Installed == nil || s.Installed.Generation != seat.Generation || s.Installed.Weight != seat.Weight) {
			if s.Installed != nil && seat.RawWeight > s.Installed.RawWeight && new(big.Int).Div(live, unit).Cmp(raw) > 0 && new(big.Int).Div(ceiling, unit).Cmp(raw) > 0 {
				return "partial weight increase reserved, awaits handoff"
			}
			return "reserved weight awaits handoff"
		}
		if live.Cmp(ceiling) > 0 && raw.Cmp(new(big.Int).Div(ceiling, unit)) >= 0 {
			return "voting ceiling reached"
		}
		units, rem := new(big.Int), new(big.Int)
		units.QuoRem(live, unit, rem)
		if units.Cmp(raw) == 0 && rem.Sign() != 0 {
			return "below the next whole bond unit"
		}
		if units.Cmp(raw) == 0 && !open && seat.Principal == s.Live {
			return "live stake installed"
		}
		if !open && units.Cmp(raw) > 0 && atQuarterLimit(q, seat, live, unit, ceiling) {
			return "quarter limit reached at the stakes now installed (no validator holds more than a quarter of the voting weight): " +
				"the raise counts once other validators raise their stake or one joins"
		}
		if open && units.Cmp(raw) > 0 {
			if a := q.LastAssessment; a != nil && !a.Historical && a.ResultID == *s.ResultID && a.Mode == "EmergencyRepair" {
				return "emergency repair retains the prior weight"
			}
			return "weight increase deferred, exact reason unknown (continuity or other selection limits)"
		}
	}
	if open {
		return "reserved stake awaits handoff"
	}
	if a := q.LastAssessment; a != nil && !a.Historical {
		if a.Mode == "Hold" {
			return "last assessment held the committee unchanged"
		}
		if a.Reason == 3 {
			return "last assessment found no feasible change, individual reason unknown"
		}
	}
	dueP, pok := new(big.Int).SetString(q.DueProgress, 10)
	dueT, tok := new(big.Int).SetString(q.DueTime, 10)
	if pok && tok && (dueP.Cmp(new(big.Int).SetUint64(q.Now.Progress)) > 0 || dueT.Cmp(new(big.Int).SetUint64(q.Now.UCTime)) > 0) {
		return fmt.Sprintf("next regular assessment due at progress %s and UC time %s", q.DueProgress, q.DueTime)
	}
	return "unknown"
}

// atQuarterLimit reports whether the seat could not gain weight from its live
// stake while every other seat keeps its installed stake: the quarter limit alone
// holds it. The election starts from each seat's full stake up to the voting
// ceiling, not from the weight already cut to the limit.
func atQuarterLimit(q *vrclient.QualityOverview, seat *vrclient.QualityStatusSeat, live, unit, ceiling *big.Int) bool {
	units := func(stake *big.Int) *big.Int {
		if stake.Cmp(ceiling) > 0 {
			stake = ceiling
		}
		return new(big.Int).Div(stake, unit)
	}
	at := -1
	all := make([]uint64, len(q.Seats))
	for i, other := range q.Seats {
		stake, ok := new(big.Int).SetString(other.Principal, 10)
		if other.ID == seat.ID {
			at, stake, ok = i, live, true
		}
		if !ok || !units(stake).IsUint64() {
			return false
		}
		all[i] = units(stake).Uint64()
	}
	capped, _, err := continuity.CappedVotes(all)
	return err == nil && at >= 0 && capped[at] <= seat.RawWeight
}
