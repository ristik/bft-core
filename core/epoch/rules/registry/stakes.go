package registry

import (
	"errors"
	"fmt"
	"math/big"

	"github.com/unicitynetwork/bft-core/core/handoff/assignment"
)

// ErrStakes refuses a change of the stake values.
var ErrStakes = errors.New("stake values refused")

// Stakes are the minimum bond and the voting limit that a SetStakeValues change puts in force. The bond unit stays that of the genesis.
type Stakes struct{ MinBond, VotingLimit *big.Int }

// StakesOf reads the values of a SetStakeValues payload.
func StakesOf(payload []byte) (Stakes, error) {
	v, err := DecodeChangePayload(KindSetStakeValues, payload)
	if err != nil {
		return Stakes{}, err
	}
	return Stakes{MinBond: v[0].(*big.Int), VotingLimit: v[1].(*big.Int)}, nil
}

// AcceptedStakes are the values that the verified changes of a result put in force at its Boundary, nil if there are none. The registry admits
// one such change at a time. It applies changes in their order, so of several the last would count.
func AcceptedStakes(changes []RegistryChange) (*Stakes, error) {
	var out *Stakes
	for _, c := range changes {
		if c.Kind == uint64(KindSetStakeValues) && c.Verdict == uint64(VerdictAccepted) {
			s, err := StakesOf(c.Payload)
			if err != nil {
				return nil, err
			}
			out = &s
		}
	}
	return out, nil
}

// CheckStakes requires that the values fit the bond unit and that enough members meet the new minimum: at most a quarter of the committee is
// below it, and the others are at least the smallest permitted committee. This must hold for the new committee and for the one that returns if
// the new one fails, because an ordinary change takes effect in both cases. If the same result raises the smallest committee, the larger one counts.
func (in FoldInput) CheckStakes(s Stakes, changes []RegistryChange) error {
	q := in.Quality
	if q == nil || !q.HasStakes() {
		return fmt.Errorf("%w: the committee has no stakes", ErrStakes)
	}
	if !assignment.StakeValuesValid(s.MinBond, s.VotingLimit, q.Policy.BondUnit) {
		return fmt.Errorf("%w: minimum bond %s and voting limit %s with a bond unit of %s", ErrStakes, s.MinBond, s.VotingLimit, q.Policy.BondUnit)
	}
	least := uint64(q.Policy.MinSeats)
	for _, c := range changes {
		if c.Kind == uint64(KindCommitteeLimits) {
			v, err := DecodeChangePayload(KindCommitteeLimits, c.Payload)
			if err != nil {
				return errors.Join(ErrStakes, err)
			}
			least = max(least, v[0].(uint64))
		}
	}
	for _, seats := range [][]assignment.QualitySeat{q.Primary, q.Recovery} {
		below := 0
		for _, seat := range seats {
			if seat.Principal.Cmp(s.MinBond) < 0 {
				below++
			}
		}
		if !MinimumHeld(len(seats), below, int(least)) {
			return fmt.Errorf("%w: %d of %d members are below the new minimum", ErrStakes, below, len(seats))
		}
	}
	return nil
}
