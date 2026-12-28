package assignment

import (
	"fmt"
	"math/big"

	"github.com/unicitynetwork/bft-core/core/continuity"
	"github.com/unicitynetwork/bft-go-base/types"
)

// QualityGenesisBondUnitParam is the decimal base-unit bond denominator in
// the immutable governed PDR. The genesis principal snapshot and this pin
// together determine the exact raw and voting weights of both projections.
const QualityGenesisBondUnitParam = "validator_quality_bond_unit"

func fineVoteUnit() *big.Int { return new(big.Int).Mul(big.NewInt(10), big.NewInt(1e18)) }

// QualityMinBond keeps admission at 100 UCT when votes use 10 UCT increments.
func QualityMinBond(unit *big.Int) *big.Int {
	if unit.Cmp(fineVoteUnit()) == 0 {
		return new(big.Int).Mul(big.NewInt(100), big.NewInt(1e18))
	}
	return new(big.Int).Set(unit)
}

// MaxSeatVotes is the most votes one member may have. The election contract tries up to 33 rosters in a call, and the cost of a trial
// grows with the votes of a seat, so this bounds its gas.
const MaxSeatVotes = 20

// StakeValuesValid are the relations of the minimum bond and the voting limit, at genesis and for every change: whole votes, at least ten
// behind the minimum, a limit not below it and at most MaxSeatVotes. They do not depend on the size of the committee.
func StakeValuesValid(minimum, limit, unit *big.Int) bool {
	if unit.Sign() <= 0 {
		return false
	}
	whole := func(x *big.Int) bool { return new(big.Int).Mod(x, unit).Sign() == 0 }
	times := func(n int64) *big.Int { return new(big.Int).Mul(unit, big.NewInt(n)) }
	return whole(minimum) && whole(limit) && minimum.Cmp(times(10)) >= 0 && limit.Cmp(minimum) >= 0 && limit.Cmp(times(MaxSeatVotes)) <= 0
}

func QualityGenesisVotes(principals []*big.Int, bondUnit *big.Int) (raw, votes []uint64, err error) {
	if !uintFits(bondUnit, 128) || bondUnit.Sign() == 0 {
		return nil, nil, fmt.Errorf("%w: genesis bond unit", ErrQualityResult)
	}
	units := make([]uint64, len(principals))
	cap := QualityMaxVotingStake()
	minimum := QualityMinBond(bondUnit)
	for i, principal := range principals {
		if !uintFits(principal, 128) || principal.Cmp(minimum) < 0 { // one genesis custody lot per seat
			return nil, nil, fmt.Errorf("%w: genesis principal at seat %d", ErrQualityResult, i)
		}
		// Preserve the full principal in the PDR and custody commitment.
		backing := principal
		if backing.Cmp(cap) > 0 {
			backing = cap
		}
		x := new(big.Int).Quo(backing, bondUnit)
		if !x.IsUint64() || x.Sign() == 0 {
			return nil, nil, fmt.Errorf("%w: genesis principal units at seat %d", ErrQualityResult, i)
		}
		units[i] = x.Uint64()
	}
	return continuity.CappedVotes(units)
}

// ValidateQualityGenesisWeights checks the pinned principal snapshot and both
// outputs of the governed conversion. The native Identity encoding does not
// include the principal, so restore it from the PDR before checking weights.
func ValidateQualityGenesisWeights(conf *types.PartitionDescriptionRecord, ids []Identity) error {
	if conf == nil {
		return ErrQualityResult
	}
	bound, err := BindQualityIncumbent(conf, conf.Epoch, ids)
	if err != nil {
		return err
	}
	encoded, err := EncodeQualityGenesisPrincipals(conf.Epoch, bound)
	if err != nil || encoded != conf.PartitionParams[QualityGenesisPrincipalsParam] {
		return fmt.Errorf("%w: genesis principal commitment", ErrQualityResult)
	}
	text := conf.PartitionParams[QualityGenesisBondUnitParam]
	unit, ok := new(big.Int).SetString(text, 10)
	if !ok || unit.String() != text {
		return fmt.Errorf("%w: genesis bond unit pin", ErrQualityResult)
	}
	principals := make([]*big.Int, len(bound))
	for i, id := range bound {
		principals[i] = id.Principal
	}
	raw, votes, err := QualityGenesisVotes(principals, unit)
	if err != nil {
		return err
	}
	for i, id := range bound {
		if id.RawWeight != raw[i] || id.Weight != votes[i] {
			return fmt.Errorf("%w: governed genesis weights disagree at seat %d", ErrQualityResult, i)
		}
	}
	return nil
}
