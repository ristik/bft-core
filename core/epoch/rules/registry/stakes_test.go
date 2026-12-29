package registry

import (
	"encoding/hex"
	"math/big"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/continuity"
	"github.com/unicitynetwork/bft-core/core/handoff/assignment"
	"github.com/unicitynetwork/bft-go-base/types"
)

func uct(n int64) *big.Int { return new(big.Int).Mul(big.NewInt(n), big.NewInt(1e18)) }

func stakes(minBond, votingLimit int64) *Stakes {
	return &Stakes{MinBond: uct(minBond), VotingLimit: uct(votingLimit)}
}

// The encoding of a state is consensus data. Without a change of the stake values it is what it was before there were any.
func TestRootStateEncodingWithStakes(t *testing.T) {
	plain := stagedState()
	require.Equal(t, plain, plain.StageStakes(nil).ResolveStakes())
	genesis, next := timing(t, 800, 500, 10_000, 18_000), timing(t, 1_000, 600, 8_000, 18_000)
	timed := plain.StageTiming(&next, genesis)
	for name, tc := range map[string]struct {
		state   RootState
		version uint64
	}{
		"none":                     {plain, 2},
		"timing only":              {timed, 4},
		"staged":                   {plain.StageStakes(stakes(150, 200)), 5},
		"staged beside a timing":   {timed.StageStakes(stakes(150, 200)), 5},
		"in force":                 {plain.StageStakes(stakes(150, 200)).ResolveStakes(), 5},
		"in force and another one": {plain.StageStakes(stakes(150, 200)).ResolveStakes().StageStakes(stakes(100, 160)), 5},
	} {
		raw, err := tc.state.Encode()
		require.NoError(t, err, name)
		require.EqualValues(t, tc.version, encodedVersion(t, raw), name)
		back, err := DecodeRootState(raw)
		require.NoError(t, err, name)
		require.Equal(t, tc.state.Stakes, back.Stakes, name)
		require.Equal(t, tc.state.StagedStakes, back.StagedStakes, name)
		require.Equal(t, tc.state.StagedTiming, back.StagedTiming, name)
	}
	digest, err := timed.StageStakes(stakes(150, 200)).Digest()
	require.NoError(t, err)
	require.Equal(t, "383aab117fc8f32f84b5eff2924c1e308214304280641a02a2147f5a74aaed3a", hex.EncodeToString(digest[:]))

	for name, change := range map[string]func(*RootState){
		"staged without a result":   func(s *RootState) { *s = GenesisRootState(2, 4); s.StagedStakes = stakes(150, 200) },
		"a limit below the minimum": func(s *RootState) { s.Stakes = stakes(150, 140) },
		"no minimum":                func(s *RootState) { s.Stakes = stakes(0, 140) },
		"too wide": func(s *RootState) {
			s.Stakes = &Stakes{MinBond: big.NewInt(1), VotingLimit: new(big.Int).Lsh(big.NewInt(1), 128)}
		},
	} {
		s := stagedState()
		change(&s)
		_, err := s.Encode()
		require.ErrorIs(t, err, ErrRootState, name)
	}
	base, err := plain.Encode()
	require.NoError(t, err)
	wrapped, err := plain.StageStakes(stakes(150, 200)).Encode()
	require.NoError(t, err)
	values := make([]byte, 32)
	values[15], values[31] = 1, 2
	for name, w := range map[string]rootStateWireV5{
		"no values":          {State: base, Stakes: []byte{}, Staged: []byte{}},
		"a wrapper inside":   {State: wrapped, Stakes: values, Staged: []byte{}},
		"values of 31 bytes": {State: base, Stakes: values[:31], Staged: []byte{}},
	} {
		w.Domain, w.Version = rootStateDomain, 5
		raw, err := types.Cbor.Marshal(w)
		require.NoError(t, err)
		_, err = DecodeRootState(raw)
		require.ErrorIs(t, err, ErrRootState, name)
	}
}

func TestCheckStakes(t *testing.T) {
	seats := func(principals ...int64) (out []assignment.QualitySeat) {
		for i, p := range principals {
			out = append(out, assignment.QualitySeat{Id: uint64(i + 1), Principal: uct(p)})
		}
		return out
	}
	eight := seats(200, 200, 200, 200, 200, 200, 140, 120)
	result := func(primary, recovery []assignment.QualitySeat) *assignment.QualityResult {
		return &assignment.QualityResult{Authority: uint8(continuity.ServicePoS), Policy: assignment.QualityPolicy{MinSeats: 4, MaxSeats: 16, BondUnit: uct(10)},
			Primary: primary, Recovery: recovery}
	}
	limits := func(least uint64) []RegistryChange {
		p, err := EncodeChange(KindCommitteeLimits, least, least, uint64(16))
		require.NoError(t, err)
		return []RegistryChange{{ID: 9, Kind: uint64(KindCommitteeLimits), Payload: p}}
	}
	none := result(eight, eight)
	none.Authority = uint8(continuity.PoA)
	for name, tc := range map[string]struct {
		quality *assignment.QualityResult
		values  *Stakes
		changes []RegistryChange
		fits    bool
	}{
		"a quarter below":                       {result(eight, eight), stakes(150, 200), nil, true},
		"more than a quarter below":             {result(seats(200, 200, 200, 200, 200, 140, 140, 120), eight), stakes(150, 200), nil, false},
		"more than a quarter of the returning":  {result(eight, seats(200, 200, 200, 200, 200, 140, 140, 120)), stakes(150, 200), nil, false},
		"a lower limit":                         {result(eight, eight), stakes(100, 120), nil, true},
		"the others are the smallest committee": {result(eight, eight), stakes(150, 200), limits(6), true},
		"a raised smallest committee":           {result(eight, eight), stakes(150, 200), limits(7), false},
		"values outside the relations":          {result(eight, eight), stakes(155, 200), nil, false},
		"a committee without stakes":            {none, stakes(150, 200), nil, false},
		"no governed result":                    {nil, stakes(150, 200), nil, false},
	} {
		err := FoldInput{Quality: tc.quality}.CheckStakes(*tc.values, tc.changes)
		require.Equal(t, tc.fits, err == nil, "%s: %v", name, err)
	}
}

func TestAcceptedStakes(t *testing.T) {
	change := func(id uint64, s *Stakes, verdict uint8) RegistryChange {
		p, err := EncodeChange(KindSetStakeValues, s.MinBond, s.VotingLimit)
		require.NoError(t, err)
		return RegistryChange{ID: id, Kind: uint64(KindSetStakeValues), Payload: p, Verdict: uint64(verdict)}
	}
	got, err := AcceptedStakes([]RegistryChange{{ID: 1, Kind: uint64(KindForceRemove)}, change(5, stakes(150, 200), VerdictAccepted)})
	require.NoError(t, err)
	require.Equal(t, stakes(150, 200), got)
	got, err = AcceptedStakes([]RegistryChange{change(5, stakes(150, 200), VerdictInvalid)})
	require.NoError(t, err)
	require.Nil(t, got)
	bad := change(5, stakes(150, 200), VerdictAccepted)
	bad.Payload = bad.Payload[:63]
	_, err = AcceptedStakes([]RegistryChange{bad})
	require.Error(t, err)
	require.NoError(t, CheckRegistryBounds([]RegistryChange{{ID: 1, Kind: uint64(KindForceRemove)}, change(5, stakes(150, 200), VerdictInvalid)}), "beside other changes")
}
