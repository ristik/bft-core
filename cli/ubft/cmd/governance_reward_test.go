package cmd

import (
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/evm/registry/client"
)

func TestGovernanceRewardBound(t *testing.T) {
	for _, text := range []string{"-1", "10.000000000000000001", "11", "0.0000000000000000001", "1e-2"} {
		_, err := runGov(t, "propose", "reward-rate", "--rate", text)
		require.ErrorContains(t, err, "0 to 10 UCT")
	}
	for text, want := range map[string]string{"0": "0", "10": "10000000000000000000", "0.000000000000000001": "1"} {
		got, err := parseRewardRate(text)
		require.NoError(t, err)
		require.Equal(t, want, got.String())
	}
}

func TestGovernanceRewardPolicy(t *testing.T) {
	a := vrclient.RewardPolicyABI
	s := &rewardState{Policy: common.HexToAddress("0x1234"), ID: 2, Rate: big.NewInt(1e18), Next: 7}
	s.snapshot.Hash = [32]byte{1}
	s.snapshot.Rate = s.Rate
	// Decode a complete static tuple through the same ABI path as the pinned client.
	fields := make([]byte, 15*32)
	for i := range 11 {
		fields[i*32+31] = byte(i + 1)
	}
	output := a.Methods["snapshotAt"].Outputs
	values, err := output.Unpack(fields)
	require.NoError(t, err)
	require.NoError(t, output.Copy(&s.snapshot, values))
	s.snapshot.Hash = [32]byte{1}
	rate := big.NewInt(2e18)
	data, err := a.Pack("queue", s.snapshot.Policy, rate, s.snapshot.Hash, s.Next)
	require.NoError(t, err)
	require.Equal(t, "0xf40d2f33", hexutil.Encode(data[:4]))
	cp := &checkedProposal{target: s.Policy, data: data, p: govProposal{Reward: &rewardReference{s.ID, s.Rate, s.Next}}}
	preview, err := cp.rewardPreview()
	require.NoError(t, err)
	require.Contains(t, preview, "1.000000000000000000 -> 2.000000000000000000")
	status, err := s.check(cp, true)
	require.NoError(t, err)
	require.Equal(t, "New", status)
	for i := range 11 {
		cp.data[4+32*i+31] ^= 1
		_, err = s.check(cp, true)
		require.Error(t, err)
		cp.data[4+32*i+31] ^= 1
	}
	cp.target = common.HexToAddress("0x5678")
	_, err = s.check(cp, true)
	require.Error(t, err)
	cp.target = s.Policy
	cp.data = append(data, 0)
	_, err = s.check(cp, true)
	require.Error(t, err)
	cp.data = data
	s.Next++
	s.Pending.State = 1
	s.Pending.Nonce = 7
	s.Pending.Policy = s.snapshot.Policy
	s.Pending.Predecessor = s.snapshot.Hash
	s.Pending.Rate = rate
	for _, want := range []string{"Queued", "Scheduled"} {
		got, err := s.check(cp, false)
		require.NoError(t, err)
		require.Equal(t, want, got)
		s.Pending.State++
	}
	s.Pending.State = 0
	status, err = s.check(cp, false)
	require.NoError(t, err)
	require.Equal(t, "Cancelled", status)
	s.ID++
	s.Rate = rate
	status, err = s.check(cp, false)
	require.NoError(t, err)
	require.Equal(t, "Active", status)
}
