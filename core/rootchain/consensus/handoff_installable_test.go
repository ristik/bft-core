package consensus

import (
	"bytes"
	"testing"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/core/epoch/runtime"
	"github.com/unicitynetwork/bft-core/core/epoch/trust"
	"github.com/unicitynetwork/bft-core/core/quorumweight"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/leader"
	"github.com/unicitynetwork/bft-core/core/trustbase"
	"github.com/unicitynetwork/bft-core/core/weightcap"
	"github.com/unicitynetwork/bft-go-base/crypto"
	"github.com/unicitynetwork/bft-go-base/types"
)

// Whatever committee the Freeze accepts, the installation accepts too: the limits of the body, of the leader policy and of the signed
// trust-base entry are the same at the largest committee and at the largest weight, and above them the Freeze refuses.
func TestTheLimitsOfTheFreezeAreThoseOfTheInstallation(t *testing.T) {
	members := func(n int, first uint64) trust.WeightSet {
		var ws trust.WeightSet
		for i := range n {
			signer, err := crypto.NewInMemorySecp256K1Signer()
			require.NoError(t, err)
			v, err := signer.Verifier()
			require.NoError(t, err)
			key, err := v.MarshalPublicKey()
			require.NoError(t, err)
			id, err := peer.IDFromBytes(append([]byte{0, 37, 8, 2, 18, 33}, key...))
			require.NoError(t, err)
			w := uint64(1)
			if i == 0 {
				w = first
			}
			ws = append(ws, trust.Member{StakingID: id.String(), NodeID: id.String(), ConsensusKey: key, Weight: w})
		}
		return ws
	}
	freeze := func(ws trust.WeightSet) (q3format.BodyV3, error) {
		var total uint64
		for _, m := range ws {
			total += m.Weight
		}
		threshold, err := quorumweight.Threshold(total)
		require.NoError(t, err)
		cfg := q3format.Q3ConfigUTBFinal(5, [32]byte{1})
		b := q3format.BodyV3{Network: 5, Epoch: 2, EarliestActivation: 40, Members: ws, RootThreshold: threshold, StateSummary: bytes.Repeat([]byte{2}, 32),
			ChangeRecordHash: bytes.Repeat([]byte{3}, 32), PredecessorHash: bytes.Repeat([]byte{4}, 32), Config: cfg}
		_, err = q3active.FreezeRules{Config: cfg}.VerifyBody(b.Encode())
		return b, err
	}
	for _, c := range []struct {
		n     int
		first uint64
	}{{1, 1}, {1, weightcap.B}, {weightcap.MaxMembers, 1}, {weightcap.MaxMembers, weightcap.B - weightcap.MaxMembers + 1}} {
		b, err := freeze(members(c.n, c.first))
		require.NoError(t, err)
		var nodes []*types.NodeInfo
		for _, m := range b.Members {
			nodes = append(nodes, &types.NodeInfo{NodeID: m.NodeID, SigKey: m.ConsensusKey, Stake: m.Weight})
		}
		_, err = leader.NewEpochReputation(bytes.Repeat([]byte{1}, 32), 2, 40, b.RootThreshold, nodes, func() (leader.LeaderHead, error) { return leader.LeaderHead{}, nil })
		require.NoError(t, err)
		_, err = utb.BuildUnsigned(nil, utb.FromWeightSet(b.Network, b.Epoch, 40, b.Members, b.RootThreshold, b.StateSummary, b.ChangeRecordHash))
		require.NoError(t, err)
	}
	_, err := freeze(members(1, weightcap.B+1))
	require.ErrorIs(t, err, q3active.ErrFreeze)
	_, err = freeze(members(2, weightcap.B))
	require.ErrorIs(t, err, q3active.ErrFreeze)
	_, err = freeze(members(weightcap.MaxMembers+1, 1))
	require.ErrorIs(t, err, q3active.ErrFreeze)
}
