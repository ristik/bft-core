package consensus

import (
	"bytes"
	"sync"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"
	q3format "github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/testutils"
	test "github.com/unicitynetwork/bft-core/internal/testutils"
	"github.com/unicitynetwork/bft-go-base/types"
)

// A root-only epoch change where one leader puts the time ahead of the clocks before the old epoch ends, and the first leader of the new
// epoch keeps the old epoch's last time. The roots refuse that block, the next leader's block is one second later than the old epoch, and
// the chain goes on without waiting for the clocks. The request the shard signed on its certificate of the old epoch is certified nowhere;
// one on the new certificate is.
func TestLiveTheFirstBlockOfAnEpochIsLaterThanTheEpochBefore(t *testing.T) {
	const ahead = rctypes.MaxClockSkewSeconds - 1
	c := newRulesClusterOf(t, q3format.Q3ConfigDerived)
	var mu sync.Mutex
	var end, refused uint64 // the last time of epoch 1, and the round of the first block that kept it
	var accepted []uint64   // the times of the later proposals of epoch 2
	c.blockTime = func(_ peer.ID, b *rctypes.BlockData) uint64 {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case b.Epoch == 1:
			if end == 0 {
				end = b.Timestamp + ahead
				return end
			}
			end = max(end, b.Timestamp)
		case refused == 0:
			refused = b.Round
			return end
		case b.Round > refused:
			accepted = append(accepted, b.Timestamp)
		}
		return b.Timestamp
	}
	si, err := c.roots[0].cm.ShardInfo(8, types.ShardID{})
	require.NoError(t, err)
	old := si.LastCR
	c.run()
	require.NoError(t, c.handoff(func() abdrc.HandoffApprovalMsg { return c.plan(nil) }))
	c.all(30*time.Second, "every root is in epoch 2", func(r *rulesRoot) bool { return r.cm.InstalledRootEpoch() == 2 })
	require.True(t, c.commits(2, 3, 30*time.Second))
	mu.Lock()
	require.NotZero(t, refused)
	require.NotEmpty(t, accepted)
	require.Greater(t, accepted[0], end)
	mu.Unlock()
	c.all(30*time.Second, "the shard is certified in epoch 2", func(r *rulesRoot) bool {
		si, err := r.cm.ShardInfo(8, types.ShardID{})
		return err == nil && si.LastCR != nil && si.LastCR.UC.GetRootEpoch() == 2
	})
	for _, r := range c.roots {
		si, err := r.cm.ShardInfo(8, types.ShardID{})
		require.NoError(t, err)
		require.Greater(t, si.LastCR.UC.UnicitySeal.Timestamp, end)
		require.Greater(t, si.LastCR.UC.UnicitySeal.RootChainRoundNumber, refused, "not the refused block")
	}

	// the shard's request on a certificate with the last time of the old epoch, the latest one it could hold
	ir := &types.InputRecord{Version: 1, PreviousHash: old.UC.InputRecord.Hash, Hash: test.RandomBytes(32), BlockHash: test.RandomBytes(32),
		SummaryValue: []byte{1}, RoundNumber: old.Technical.Round, Epoch: old.Technical.Epoch, Timestamp: end}
	req := testutils.CreateBlockCertificationRequest(t, ir, 8, c.shard)
	for _, r := range c.roots { // retained until a round start judges it, or refused at once
		_ = r.cm.RequestCertification(t.Context(), IRChangeRequest{Partition: 8, Reason: Quorum, RootEpoch: 2, Requests: []*certification.BlockCertificationRequest{req}})
	}
	require.True(t, c.commits(2, 5, 30*time.Second))
	for _, r := range c.roots {
		si, err := r.cm.ShardInfo(8, types.ShardID{})
		require.NoError(t, err)
		require.False(t, bytes.Equal(si.LastCR.UC.InputRecord.BlockHash, ir.BlockHash))
	}
	c.certifyShard()

	// a root that restarts judges the epoch as before and goes on with the others
	r := c.roots[1]
	r.stop()
	c.open(r)
	require.EqualValues(t, 2, r.cm.InstalledRootEpoch())
	c.runRoot(r)
	require.True(t, c.commits(2, 3, 30*time.Second))
}
