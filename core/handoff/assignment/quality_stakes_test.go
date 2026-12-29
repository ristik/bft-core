package assignment

import (
	"encoding/json"
	"math/big"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/continuity"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	"github.com/unicitynetwork/bft-core/core/weightcap"
	"github.com/unicitynetwork/bft-go-base/types"
)

func uct(n int64) *big.Int { return new(big.Int).Mul(big.NewInt(n), big.NewInt(1e18)) }

// The file of the contracts says which committees are accepted after a change of the minimum bond or the voting limit.
func TestSharedStakeValues(t *testing.T) {
	raw, err := os.ReadFile("testdata/stake-values.json")
	require.NoError(t, err)
	var file struct {
		Unit  int64
		Cases []struct {
			Name             string
			Minimum, Limit   int64
			Authority, Mode  uint8
			Silent, Excluded uint16
			Old, Next        [][]int64
			Reasons          []uint8
			Accepted         bool
		}
	}
	require.NoError(t, json.Unmarshal(raw, &file))
	require.Greater(t, len(file.Cases), 20)
	word := func(kind, id, key int64) vrword.Word {
		return vrword.Keccak([]byte{byte(kind), byte(id), byte(key)})
	}
	seats := func(rows [][]int64) (out []QualitySeat) {
		for _, r := range rows {
			key := int64(0)
			if len(r) >= 4 {
				key = r[3]
			}
			votes := r[2]
			if len(r) == 5 {
				votes = r[4]
			}
			out = append(out, QualitySeat{Id: uint64(r[0]), Generation: 1, Principal: uct(r[1]), Weight: uint64(votes), RawWeight: uint64(r[2]),
				RootNodeWord: word(1, r[0], 0), RootKeyHash: word(2, r[0], key), EvmNodeWord: word(3, r[0], 0), EvmKeyHash: word(4, r[0], 0)})
		}
		return out
	}
	for _, c := range file.Cases {
		p := fineVotingPolicy()
		p.BondUnit, p.MinBond, p.MaxVotingStake = uct(file.Unit), uct(c.Minimum), uct(c.Limit)
		r := QualityResult{Authority: c.Authority, Mode: c.Mode, Policy: p, Excluded: c.Excluded, Departures: c.Reasons, Primary: seats(c.Next), Recovery: seats(c.Old)}
		if c.Authority == uint8(continuity.ServicePoS) {
			r.Classes = QualityClasses{Silent: c.Silent, Poor: c.Silent, PoorEvm: c.Silent, Healthy: uint16(1<<len(c.Old)-1) &^ c.Silent}
		}
		r.Policy.ModuleTag = domain("unicity.vr.pos-p85.v1")
		require.NoError(t, r.Policy.validate(true), c.Name)
		err := r.verifySeatWeights(r.Primary)
		if err == nil {
			err = r.verifySeatWeights(r.Recovery)
		}
		if err == nil {
			err = r.checkStakeValues()
		}
		if err == nil {
			err = r.checkLimits(qualityMembers(r.Recovery), qualityMembers(r.Primary))
		}
		require.Equal(t, c.Accepted, err == nil, "%s: %v", c.Name, err)
	}
}

func TestGenesisStakeValues(t *testing.T) {
	read := func(unit, minimum, limit string) (StakeValues, error) {
		params := map[string]string{}
		for name, v := range map[string]string{QualityGenesisBondUnitParam: unit, QualityGenesisMinBondParam: minimum, QualityGenesisVotingLimitParam: limit} {
			if v != "" {
				params[name] = v
			}
		}
		return GenesisStakeValues(&types.PartitionDescriptionRecord{PartitionParams: params})
	}
	text := func(n int64) string { return uct(n).String() }

	v, err := read("", "", "")
	require.NoError(t, err)
	require.Error(t, v.CheckPolicy(fineVotingPolicy()), "a network without stakes accepts no result with stakes")

	v, err = read(text(10), "", "")
	require.NoError(t, err)
	require.Equal(t, StakeValues{BondUnit: uct(10), MinBond: uct(100), VotingLimit: uct(200)}, v)
	require.NoError(t, v.CheckPolicy(fineVotingPolicy()))

	v, err = read(text(10), text(120), text(160))
	require.NoError(t, err)
	require.Equal(t, StakeValues{BondUnit: uct(10), MinBond: uct(120), VotingLimit: uct(160)}, v)
	p := fineVotingPolicy()
	require.ErrorContains(t, v.CheckPolicy(p), "not those in force")
	p.MinBond, p.MaxVotingStake = uct(120), uct(160)
	require.NoError(t, v.CheckPolicy(p))
	p.BondUnit = uct(1)
	require.Error(t, v.CheckPolicy(p))

	raw, votes, err := QualityGenesisVotes([]*big.Int{uct(200), uct(125), uct(120), uct(120), uct(120), uct(120)}, v)
	require.NoError(t, err)
	require.Equal(t, []uint64{16, 12, 12, 12, 12, 12}, raw)
	require.Equal(t, raw, votes)
	_, _, err = QualityGenesisVotes([]*big.Int{uct(200), uct(119), uct(120), uct(120), uct(120), uct(120)}, v)
	require.ErrorIs(t, err, ErrQualityResult)

	for name, bad := range map[string][3]string{
		"one vote at the minimum":   {text(100), text(100), text(200)},
		"one vote by default":       {text(100), "", ""},
		"four votes at the limit":   {text(50), text(100), text(200)},
		"only a minimum":            {text(10), text(120), ""},
		"only a limit":              {text(10), "", text(160)},
		"not whole votes":           {text(10), text(125), text(200)},
		"too many votes":            {text(10), text(100), text(10 * (MaxSeatVotes + 1))},
		"a limit below the minimum": {text(10), text(200), text(100)},
		"a leading zero":            {text(10), "0" + text(100), text(200)},
		"no number":                 {text(10), "many", text(200)},
		"a unit of zero":            {"0", text(100), text(200)},
	} {
		_, err = read(bad[0], bad[1], bad[2])
		require.ErrorIs(t, err, ErrQualityResult, name)
	}
}

// Sixteen members with 4,096 votes have the largest permitted total. All steps give the exact numbers there, and the limit can be lowered.
func TestCommitteeWithThousandsOfVotes(t *testing.T) {
	const members, most = 16, 4096
	values := func(minimum, limit int64) StakeValues {
		return StakeValues{BondUnit: uct(1), MinBond: uct(minimum), VotingLimit: uct(limit)}
	}
	principals := make([]*big.Int, members)
	for i := range principals {
		principals[i] = uct(most + int64(i))
	}
	require.True(t, values(1000, most).Valid())
	raw, votes, err := QualityGenesisVotes(principals, values(1000, most))
	require.NoError(t, err)
	require.Equal(t, raw, votes)
	require.Equal(t, weightcap.B, sumOf(votes))

	committee := func(ids []int, votes func(id int) uint64) (out []QualitySeat) {
		for _, id := range ids {
			w := func(kind int) vrword.Word { return vrword.Keccak([]byte{byte(kind), byte(id)}) }
			principal := int64(most + 100)
			if votes(id) < 1000 {
				principal = int64(votes(id))
			}
			out = append(out, QualitySeat{Id: uint64(id), Generation: 1, Principal: uct(principal), Weight: votes(id), RawWeight: votes(id),
				RootNodeWord: w(1), RootKeyHash: w(2), EvmNodeWord: w(3), EvmKeyHash: w(4)})
		}
		return out
	}
	check := func(limit int64, old, next []QualitySeat, reasons []uint8) error {
		p := fineVotingPolicy()
		p.BondUnit, p.MinBond, p.MaxVotingStake = uct(1), uct(1000), uct(limit)
		require.NoError(t, p.validate(true))
		r := QualityResult{Authority: uint8(continuity.ServicePoS), Mode: uint8(continuity.Routine), Policy: p, Departures: reasons, Primary: next, Recovery: old,
			Classes: QualityClasses{Healthy: uint16(1<<len(old) - 1)}}
		require.NoError(t, r.verifySeatWeights(r.Recovery))
		if err := r.verifySeatWeights(r.Primary); err != nil {
			return err
		}
		if err := r.checkStakeValues(); err != nil {
			return err
		}
		return r.checkLimits(qualityMembers(old), qualityMembers(next))
	}
	ids := make([]int, members)
	for i := range ids {
		ids[i] = i + 1
	}
	all := func(votes uint64) func(int) uint64 { return func(int) uint64 { return votes } }
	but := func(member int, its, others uint64) func(int) uint64 {
		return func(id int) uint64 {
			if id == member {
				return its
			}
			return others
		}
	}
	stay := make([]uint8, members)
	leaves := append(make([]uint8, members-1), uint8(continuity.VoluntaryExit))
	full := committee(ids, all(most))
	replaced := func(votes uint64) []QualitySeat {
		return committee(append(append([]int{}, ids[:members-1]...), members+1), but(members+1, votes, most))
	}

	require.NoError(t, check(most, full, full, stay))
	require.NoError(t, check(3000, full, full, stay), "above a lowered limit the members can stay as they are")
	require.NoError(t, check(3000, full, committee(ids, but(1, 3000, most)), stay), "or come down to the limit")
	require.ErrorContains(t, check(3000, full, committee(ids, but(1, 2999, most)), stay), "unsupported reduction", "one vote below the limit has no reason")
	require.ErrorContains(t, check(3000, committee(ids, but(1, 4000, most)), committee(ids, but(1, 4001, most)), stay), "above the voting limit", "one vote more is a gain")
	require.NoError(t, check(most, full, replaced(most), leaves))
	require.NoError(t, check(3000, full, replaced(3000), leaves))
	require.ErrorContains(t, check(3000, full, replaced(3001), leaves), "above the voting limit", "a new member has at most the limit")
	require.ErrorContains(t, check(most, full, replaced(999), leaves), "below the minimum bond", "and at least the minimum")
}

func sumOf(votes []uint64) (total uint64) {
	for _, v := range votes {
		total += v
	}
	return total
}
