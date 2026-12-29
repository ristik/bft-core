package cmd

import (
	"compress/gzip"
	"encoding/json"
	"math/big"
	"os"
	"testing"

	"github.com/ethereum/go-ethereum/common"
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
	// The deployment report and these four accounts come from a standalone
	// script/vr-pos-genesis.sh run at unicity-pos-contracts b2df2a977.
	f, err := os.Open("testdata/vr-genesis-pos16/quality-children.json.gz")
	require.NoError(t, err)
	defer f.Close()
	z, err := gzip.NewReader(f)
	require.NoError(t, err)
	defer z.Close()
	var sample struct {
		Deployment vrDeploymentFile
		Alloc      map[common.Address]vrAllocAccount
	}
	require.NoError(t, json.NewDecoder(z).Decode(&sample))
	d := sample.Deployment
	require.True(t, d.Pos)
	require.NoError(t, checkQualityChildren(d, sample.Alloc, d.QualityLimitsCodeHash, d.SelectionCoreCodeHash))
	for _, c := range []struct {
		role          string
		parent        common.Address
		createNonce   uint64
		address, hash string
	}{
		{"qualityLimits", vrGenesisAddress(12), 0, d.QualityLimits, d.QualityLimitsCodeHash},
		{"selectionCore", common.HexToAddress(d.Selection), 1, d.SelectionCore, d.SelectionCoreCodeHash},
	} {
		t.Run(c.role, func(t *testing.T) {
			alloc := sample.Alloc
			child := common.HexToAddress(c.address)
			require.Contains(t, alloc, child)
			require.Contains(t, alloc[c.parent].Code, lowerHex(child.Bytes())[2:])
			require.ErrorContains(t, checkQualityChild(alloc, c.role, c.parent, c.createNonce, c.address, c.hash, ""), "unreviewed")
			require.ErrorIs(t, checkQualityChild(alloc, c.role, c.parent, 1-c.createNonce, c.address, c.hash, c.hash), ErrVRGenesis)
			require.ErrorIs(t, checkQualityChild(alloc, c.role, c.parent, c.createNonce, c.address, "", c.hash), ErrVRGenesis)
			require.ErrorIs(t, checkQualityChild(alloc, c.role, c.parent, c.createNonce, c.parent.Hex(), c.hash, c.hash), ErrVRGenesis)
			acct := alloc[child]
			acct.Nonce = "0x2"
			alloc[child] = acct
			require.ErrorIs(t, checkQualityChild(alloc, c.role, c.parent, c.createNonce, c.address, c.hash, c.hash), ErrVRGenesis)
			acct.Nonce = "0x1"
			alloc[child] = acct
		})
	}
}
