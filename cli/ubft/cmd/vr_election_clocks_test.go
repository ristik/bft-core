package cmd

import (
	"encoding/binary"
	"math"
	"testing"

	"github.com/stretchr/testify/require"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	epochtrust "github.com/unicitynetwork/bft-core/core/epoch/trust"
	"github.com/unicitynetwork/bft-core/evm/registry/schema"
	"github.com/unicitynetwork/bft-go-base/types"
)

func TestVRClockPair(t *testing.T) {
	in, _, _ := posElectionFixture(t)
	tb := &types.RootTrustBaseV1{NetworkID: types.NetworkID(in.Pos.RootNetwork)}
	for _, tc := range []struct {
		rounds, seconds uint64
		valid           bool
	}{
		{600, 1200, true}, {601, 1200, false},
		{302400, 604800, true}, {302401, 604800, false},
		{0, 1, false}, {1, 0, false}, {1 << 63, math.MaxUint64, false},
	} {
		p := *in.Pos
		p.CadenceRounds, p.CadenceSeconds = tc.rounds, tc.seconds
		err := vrCheckPos(&p, tb)
		if tc.valid {
			require.NoError(t, err)
		} else {
			require.ErrorContains(t, err, "election cadence", "%d/%d", tc.rounds, tc.seconds)
		}
	}
}

func TestVRClockPairCachedInGenesis(t *testing.T) {
	in, d, _ := posElectionFixture(t)
	in.Pos.CadenceRounds, in.Pos.CadenceSeconds = 600, 1200
	state := vrStorage{}
	require.NoError(t, vrPosExpectedState(in, d, nil, state, [32]byte{}))
	require.Equal(t, packed([3]uint64{0, 4, 1}, [3]uint64{4, 8, 600}, [3]uint64{12, 8, 1200}), state[vrschema.VRSlot(17)])
}

func TestFirstElectionUsesProfileUCTime(t *testing.T) {
	v := vrFixtureInput(t)
	in, d, _ := posElectionFixture(t)
	const start uint64 = 1797900000
	v.profile.GenesisUCTime = start
	var bindings []epochtrust.Binding
	for _, i := range v.identities {
		bindings = append(bindings, epochtrust.Binding{RootNodeID: i.RootNodeID, EVMNodeID: i.EVMNodeID})
	}
	word, err := vrHex("network", v.input.Network, 32)
	require.NoError(t, err)
	in.Pos.CadenceRounds, in.Pos.CadenceSeconds = 600, 1200
	in.Pos.RootNetwork = uint64(v.tb.NetworkID)
	plan := vrPlanInput{tb: v.tb, conf: v.full, bindings: bindings, profile: v.profile, network: [32]byte(word), governorSigners: v.input.GovernorSigners, limits: in.Limits, fees: v.input.Fees, pos: in.Pos}
	got, ids, err := vrPlan(plan)
	require.NoError(t, err)
	require.Equal(t, start, got.Pos.GenesisUCTime)
	state := vrStorage{}
	require.NoError(t, vrPosExpectedState(got, d, nil, state, [32]byte{}))
	election, err := vrPosElectionExpected(got, d, word, vrword.Word{})
	require.NoError(t, err)
	for name, anchor := range map[string]vrword.Word{"registry": state[vrschema.VRSlot(27)], "policy": election[vrword.U64(10)]} {
		t.Run(name, func(t *testing.T) {
			require.Equal(t, packed([3]uint64{8, 8, start}), anchor)
			first := vrschema.CertifiedClock{UCTime: binary.BigEndian.Uint64(anchor[16:24])}
			interval := vrschema.ElectionInterval{Rounds: got.Pos.CadenceRounds, UCSeconds: got.Pos.CadenceSeconds}
			require.False(t, interval.Due(first, vrschema.CertifiedClock{Progress: 600, UCTime: start + 1199}))
			require.True(t, interval.Due(first, vrschema.CertifiedClock{Progress: 600, UCTime: start + 1200}))
		})
	}
	v.input, v.identities = got, ids
	require.NoError(t, vrReplan(v))
	v.input.Pos.GenesisUCTime--
	require.ErrorIs(t, vrReplan(v), ErrVRGenesis)
	plan.profile.GenesisUCTime = 0
	_, _, err = vrPlan(plan)
	require.ErrorIs(t, err, ErrVRGenesis)
}
