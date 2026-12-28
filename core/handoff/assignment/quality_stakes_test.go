package assignment

import (
	"encoding/json"
	"math/big"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/continuity"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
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
			if len(r) == 4 {
				key = r[3]
			}
			out = append(out, QualitySeat{Id: uint64(r[0]), Generation: 1, Principal: uct(r[1]), Weight: uint64(r[2]), RawWeight: uint64(r[2]),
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

	_, err = read(text(100), text(100), text(200))
	require.NoError(t, err, "at most four votes")
	for name, bad := range map[string][3]string{
		"only a minimum":            {text(10), text(120), ""},
		"only a limit":              {text(10), "", text(160)},
		"not whole votes":           {text(10), text(125), text(200)},
		"too many votes":            {text(10), text(100), text(210)},
		"a limit below the minimum": {text(100), text(200), text(100)},
		"a leading zero":            {text(10), "0" + text(100), text(200)},
		"no number":                 {text(10), "many", text(200)},
		"a unit of zero":            {"0", text(100), text(200)},
	} {
		_, err = read(bad[0], bad[1], bad[2])
		require.ErrorIs(t, err, ErrQualityResult, name)
	}
}
