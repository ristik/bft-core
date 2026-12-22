package cmd

import (
	"math"
	"testing"

	"github.com/stretchr/testify/require"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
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
	require.Equal(t, vrword.Word{}, state[vrschema.VRSlot(27)])
}
