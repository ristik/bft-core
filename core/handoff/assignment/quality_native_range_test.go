package assignment

import (
	"encoding/json"
	"math/big"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/continuity"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
)

func TestNativeRangeReference(t *testing.T) {
	type seat struct{ Identity, Principal, Weight, Binding uint64 }
	var vectors struct {
		Model string
		Cases []struct {
			Name                   string
			Old, New               []seat
			Minimum, Maximum       uint8
			Native, Work, Accepted bool
			Reasons                []uint8
		}
	}
	raw, err := os.ReadFile("../../continuity/testdata/native-range.json")
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(raw, &vectors))
	require.Equal(t, "13b5515f42a7b07d7dd70fcfb891049a311b02b2", vectors.Model)
	require.Len(t, vectors.Cases, 11)
	roster := func(in []seat) []QualitySeat {
		out := make([]QualitySeat, len(in))
		for i, s := range in {
			out[i] = QualitySeat{Id: s.Identity, Generation: 1, Weight: s.Weight, RawWeight: s.Weight,
				RootNodeWord: vrword.U64(s.Identity), RootKeyHash: vrword.U64(s.Identity),
				EvmNodeWord: vrword.U64(s.Identity), EvmKeyHash: vrword.U64(s.Binding), Principal: new(big.Int).SetUint64(s.Principal)}
		}
		return out
	}
	for _, c := range vectors.Cases {
		t.Run(c.Name, func(t *testing.T) {
			r := QualityResult{Authority: uint8(continuity.ServicePoS), Mode: uint8(continuity.Routine),
				Policy:  QualityPolicy{MinSeats: c.Minimum, MaxSeats: c.Maximum},
				Primary: roster(c.New), Recovery: roster(c.Old), Departures: c.Reasons,
				BaseChanges: vrword.Keccak(vrword.Encode(domain("unicity.vr.changes.v1"), vrword.U64(0)))}
			if c.Native {
				r.Authority = uint8(continuity.Native)
			}
			if c.Work {
				r.BaseChanges = vrword.Keccak(vrword.Encode(domain("unicity.vr.changes.v1"), vrword.U64(1), vrword.U64(1), vrword.U64(4), vrword.U64(1)))
			}
			err := r.checkLimits(qualityMembers(r.Recovery), qualityMembers(r.Primary))
			require.Equal(t, c.Accepted, err == nil, "%v", err)
		})
	}
}

func TestQualityPartialAwardAndProvenCarry(t *testing.T) {
	r := QualityResult{Authority: uint8(continuity.ServicePoS), Mode: uint8(continuity.Routine),
		Policy:   QualityPolicy{BondUnit: big.NewInt(100), MinBond: big.NewInt(100), MaxVotingStake: big.NewInt(200), MinSeats: 4, MaxSeats: 16},
		Excluded: 1, DoubleSigned: 1, Departures: make([]uint8, 6)}
	for i, w := range []uint64{2, 2, 1, 1, 1, 1} {
		r.Recovery = append(r.Recovery, QualitySeat{Id: uint64(i + 1), Weight: w, RawWeight: w, Principal: big.NewInt(int64(w) * 100)})
	}
	r.Primary = append(r.Primary, r.Recovery...)
	r.Primary[0].Weight, r.Primary[0].RawWeight = 1, 1
	r.Primary = append(r.Primary, QualitySeat{Id: 7, Weight: 1, RawWeight: 1, Principal: big.NewInt(900)})
	check := func() error { return r.checkLimits(qualityMembers(r.Recovery), qualityMembers(r.Primary)) }
	require.NoError(t, check())
	r.DoubleSigned = 0
	require.ErrorContains(t, check(), "unsupported reduction")
	r.DoubleSigned = 1
	r.Recovery, r.Primary = r.Primary, r.Recovery
	r.Departures = append(r.Departures, uint8(continuity.VoluntaryExit))
	require.ErrorContains(t, check(), "excluded weight")
}

func TestQualityPublicGenesisStakeLimit(t *testing.T) {
	unit := new(big.Int).Mul(big.NewInt(100), big.NewInt(1e18))
	principals := []*big.Int{new(big.Int), unit, unit, unit, unit, unit, unit, unit}
	for _, amount := range []int64{200, 201, 2000000} {
		principals[0].Mul(big.NewInt(amount), big.NewInt(1e18))
		raw, votes, err := QualityGenesisVotes(principals, StakeValues{BondUnit: unit, MinBond: unit, VotingLimit: QualityMaxVotingStake()})
		require.NoError(t, err)
		require.Equal(t, []uint64{2, 1, 1, 1, 1, 1, 1, 1}, raw)
		require.Equal(t, raw, votes)
		require.Equal(t, new(big.Int).Mul(big.NewInt(amount), big.NewInt(1e18)), principals[0])
	}
}

func TestQualityAbsoluteCeiling(t *testing.T) {
	// At 50 UCT per unit the same 200 UCT parameter backs four votes.
	unit := new(big.Int).Mul(big.NewInt(50), big.NewInt(1e18))
	var principals []*big.Int
	for range 8 {
		principals = append(principals, new(big.Int).Mul(unit, big.NewInt(10)))
	}
	raw, votes, err := QualityGenesisVotes(principals, StakeValues{BondUnit: unit, MinBond: unit, VotingLimit: QualityMaxVotingStake()})
	require.NoError(t, err)
	require.Equal(t, []uint64{4, 4, 4, 4, 4, 4, 4, 4}, raw)
	require.Equal(t, raw, votes)
}

// fineVotingPolicy has votes of 10 UCT, a minimum of 100 and a limit of 200 UCT.
func fineVotingPolicy() QualityPolicy {
	return QualityPolicy{
		Profile: 1, MinSeats: 4, MaxSeats: 16, MaxVotes: 65536, MaxOffers: 20, MaxLots: 1,
		Turns: 8, CollectorMin: 4, TurnMin: 4, HorizonFactor: 2, GapFactor: 4, GapOffset: 4,
		Regular: QualityInterval{1, 2}, EmergencyMin: QualityInterval{1, 2},
		ShareCap: QualityRate{1, 4}, Turnover: QualityRate{1, 4}, RoutineDistance: QualityRate{1, 2}, RepairDistance: QualityRate{2, 3},
		PoorRate: QualityRate{1, 2}, HealthyRate: QualityRate{7, 8}, OtherPoorMax: 1, FirstExclusion: 2, MaxExclusion: 8, NewcomerDeferral: 1,
		BondUnit: uct(10), MinBond: uct(100), MaxVotingStake: uct(200),
	}
}

func TestQualityFineVotingProfile(t *testing.T) {
	p := fineVotingPolicy()
	require.NoError(t, p.validate(true))
	for _, amount := range []*big.Int{p.BondUnit, p.MinBond, p.MaxVotingStake} {
		amount.Add(amount, big.NewInt(1))
		require.ErrorContains(t, p.validate(true), "minimum bond and voting limit")
		amount.Sub(amount, big.NewInt(1))
	}
	// The contract refuses these policies too.
	for _, change := range []func(*QualityPolicy){
		func(q *QualityPolicy) { q.TurnMin = 3 },
		func(q *QualityPolicy) { q.TurnMin = 5 },
		func(q *QualityPolicy) { q.PoorRate = QualityRate{1, 3} },
		func(q *QualityPolicy) { q.PoorRate = QualityRate{2, 4} },
		func(q *QualityPolicy) { q.HealthyRate = QualityRate{3, 4} },
	} {
		q := p
		change(&q)
		require.ErrorContains(t, q.validate(true), "PoS policy")
	}
	principals := []*big.Int{uct(201), uct(119), uct(100), uct(100), uct(100), uct(100), uct(100), uct(100)}
	raw, votes, err := QualityGenesisVotes(principals, StakeValues{BondUnit: p.BondUnit, MinBond: p.MinBond, VotingLimit: p.MaxVotingStake})
	require.NoError(t, err)
	require.Equal(t, []uint64{20, 11, 10, 10, 10, 10, 10, 10}, raw)
	require.Equal(t, raw, votes)
	principals[0] = uct(99)
	_, _, err = QualityGenesisVotes(principals, StakeValues{BondUnit: p.BondUnit, MinBond: p.MinBond, VotingLimit: p.MaxVotingStake})
	require.ErrorIs(t, err, ErrQualityResult)
}
