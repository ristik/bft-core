package cmd

import (
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	ethcrypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/stretchr/testify/require"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
)

func TestGovernedElectionStakeSlot(t *testing.T) {
	in, d, _ := posElectionFixture(t)
	in.QualityProfile = 1
	in.Pos.MinBond = "120000000000000000000"
	in.Pos.MaxVotingStake = "150000000000000000000"
	d.Views = vrGenesisAddress(11).Hex()
	network, err := vrHex("network", in.Network, 32)
	require.NoError(t, err)
	state, err := vrPosElectionExpected(in, d, network, vrword.Word{})
	require.NoError(t, err)
	want := packed([3]uint64{0, 8, in.Pos.CadenceRounds}, [3]uint64{8, 8, in.Pos.CadenceSeconds})
	limit, ok := new(big.Int).SetString(in.Pos.MaxVotingStake, 10)
	require.True(t, ok)
	limit.FillBytes(want[:16])
	require.Equal(t, want, state[vrword.U64(26)])
	in.Pos.MaxVotingStake = ""
	_, err = vrPosElectionExpected(in, d, network, vrword.Word{})
	require.ErrorIs(t, err, ErrVRGenesis)
}

func TestGovernedChildAllocations(t *testing.T) {
	for role, parent := range map[string]common.Address{
		"qualityLimits": vrGenesisAddress(12),
		"selectionCore": common.HexToAddress("0xd4650d6e4ee28e85749877bb7e589973a9c3a14d"),
	} {
		child := ethcrypto.CreateAddress(parent, 1)
		code := []byte{0x60, 0x01}
		hash := ethcrypto.Keccak256Hash(code).Hex()
		alloc := map[common.Address]vrAllocAccount{child: {Code: lowerHex(code), Nonce: "0x1"}}
		require.NoError(t, checkQualityChild(alloc, role, parent, child.Hex(), hash, hash))
		require.ErrorContains(t, checkQualityChild(alloc, role, parent, child.Hex(), hash, ""), "unreviewed")
		require.ErrorIs(t, checkQualityChild(alloc, role, parent, child.Hex(), "", hash), ErrVRGenesis)
		require.ErrorIs(t, checkQualityChild(alloc, role, parent, parent.Hex(), hash, hash), ErrVRGenesis)
		alloc[child] = vrAllocAccount{Code: lowerHex(code), Nonce: "0x2"}
		require.ErrorIs(t, checkQualityChild(alloc, role, parent, child.Hex(), hash, hash), ErrVRGenesis)
	}
}
