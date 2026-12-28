package assignment

import (
	"errors"
	"fmt"
	"math/big"

	"github.com/unicitynetwork/bft-core/core/continuity"
	"github.com/unicitynetwork/bft-go-base/types"
)

// QualityGenesisBondUnitParam is the decimal base-unit bond denominator in
// the immutable governed PDR. The genesis principal snapshot and this pin
// together determine the exact raw and voting weights of both projections.
const QualityGenesisBondUnitParam = "validator_quality_bond_unit"

// QualityGenesisMinBondParam and QualityGenesisVotingLimitParam are the minimum bond and the voting limit of the genesis, in decimal base
// units. A configuration has both or neither. Without them they are 100 and 200 UCT.
const (
	QualityGenesisMinBondParam     = "validator_quality_min_bond"
	QualityGenesisVotingLimitParam = "validator_quality_voting_limit"
)

func fineVoteUnit() *big.Int { return new(big.Int).Mul(big.NewInt(10), big.NewInt(1e18)) }

// QualityMaxVotingStake is the voting limit of a genesis that gives none: 200 UCT.
func QualityMaxVotingStake() *big.Int { return new(big.Int).Mul(big.NewInt(200), big.NewInt(1e18)) }

// QualityMinBond keeps admission at 100 UCT when votes use 10 UCT increments.
func QualityMinBond(unit *big.Int) *big.Int {
	if unit.Cmp(fineVoteUnit()) == 0 {
		return new(big.Int).Mul(big.NewInt(100), big.NewInt(1e18))
	}
	return new(big.Int).Set(unit)
}

// StakeValues are the minimum bond and the voting limit in force, with the bond unit of the genesis, which never changes. The zero value is that of
// a network without stakes.
type StakeValues struct{ BondUnit, MinBond, VotingLimit *big.Int }

// coarseVotes tells whether a member has at most four votes. Such a network is of the older kind, and StakeValuesValid does not apply to it.
func coarseVotes(limit, unit *big.Int) bool { return limit.Cmp(new(big.Int).Lsh(unit, 2)) <= 0 }

// GenesisStakeValues are the stake values of the EVM genesis configuration, zero if it has no bond unit.
func GenesisStakeValues(conf *types.PartitionDescriptionRecord) (StakeValues, error) {
	if _, ok := conf.PartitionParams[QualityGenesisBondUnitParam]; !ok {
		return StakeValues{}, nil
	}
	amount := func(name string) (*big.Int, error) {
		text := conf.PartitionParams[name]
		x, ok := new(big.Int).SetString(text, 10)
		if !ok || x.String() != text || x.Sign() <= 0 || x.BitLen() > 128 {
			return nil, fmt.Errorf("%w: genesis value %s", ErrQualityResult, name)
		}
		return x, nil
	}
	unit, err := amount(QualityGenesisBondUnitParam)
	if err != nil {
		return StakeValues{}, err
	}
	v := StakeValues{BondUnit: unit, MinBond: QualityMinBond(unit), VotingLimit: QualityMaxVotingStake()}
	_, hasMinimum := conf.PartitionParams[QualityGenesisMinBondParam]
	_, hasLimit := conf.PartitionParams[QualityGenesisVotingLimitParam]
	if !hasMinimum && !hasLimit {
		return v, nil
	}
	var err1, err2 error
	v.MinBond, err1 = amount(QualityGenesisMinBondParam)
	v.VotingLimit, err2 = amount(QualityGenesisVotingLimitParam)
	if err := errors.Join(err1, err2); err != nil {
		return StakeValues{}, err
	}
	if !v.Valid() {
		return StakeValues{}, fmt.Errorf("%w: genesis minimum bond and voting limit", ErrQualityResult)
	}
	return v, nil
}

// Valid tells whether the values can be those of a genesis. Only a network of the older kind is exempt from the relations.
func (v StakeValues) Valid() bool {
	return v.BondUnit != nil && v.BondUnit.Sign() > 0 && v.MinBond.Cmp(v.BondUnit) >= 0 && v.VotingLimit.Cmp(v.MinBond) >= 0 &&
		(coarseVotes(v.VotingLimit, v.BondUnit) || StakeValuesValid(v.MinBond, v.VotingLimit, v.BondUnit))
}

// CheckPolicy requires that a result was made with the values in force.
func (v StakeValues) CheckPolicy(p QualityPolicy) error {
	if v.BondUnit == nil {
		return fmt.Errorf("%w: the genesis has no stake values", ErrQualityResult)
	}
	if p.BondUnit.Cmp(v.BondUnit) != 0 || p.MinBond.Cmp(v.MinBond) != 0 || p.MaxVotingStake.Cmp(v.VotingLimit) != 0 {
		return fmt.Errorf("%w: minimum bond %s and voting limit %s are not those in force, %s and %s", ErrQualityResult, p.MinBond, p.MaxVotingStake, v.MinBond, v.VotingLimit)
	}
	return nil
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

func QualityGenesisVotes(principals []*big.Int, v StakeValues) (raw, votes []uint64, err error) {
	bondUnit, minimum, cap := v.BondUnit, v.MinBond, v.VotingLimit
	if !uintFits(bondUnit, 128) || bondUnit.Sign() == 0 || minimum == nil || cap == nil {
		return nil, nil, fmt.Errorf("%w: genesis bond unit", ErrQualityResult)
	}
	units := make([]uint64, len(principals))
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
	values, err := GenesisStakeValues(conf)
	if err != nil {
		return err
	}
	principals := make([]*big.Int, len(bound))
	for i, id := range bound {
		principals[i] = id.Principal
	}
	raw, votes, err := QualityGenesisVotes(principals, values)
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
