package consensus

import (
	"bytes"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/internal/testutils/q3fixture"
	"github.com/unicitynetwork/bft-core/core/shardnode"
)

func TestShardCertifiedBlockInterval(t *testing.T) {
	for _, tc := range []struct {
		name   string
		params map[string]string
	}{
		{name: "disabled"},
		{name: "one_second", params: map[string]string{shardnode.MinCertifiedBlockIntervalParam: "1s"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newShardWorld(t, shardWorldConfig{
				names:   []string{"H", "a", "b", "c"},
				options: q3fixture.Options{PeerEVM: true, EVMT2: 5 * time.Second, Params: tc.params},
				timeout: 2 * time.Second, blockRate: 250 * time.Millisecond,
				shardOpts: shardnode.DefaultBFTClientOptions, buildEveryRound: true,
			})
			findBlocks := func() (blocks []certSample) {
				for _, c := range w.certsSince(0) {
					if c.ir.Epoch == liveShardEpoch && len(c.ir.BlockHash) > 0 && (len(blocks) == 0 || !bytes.Equal(c.ir.BlockHash, blocks[len(blocks)-1].ir.BlockHash)) {
						blocks = append(blocks, c)
					}
				}
				return blocks
			}
			w.waitFor("three consecutive execution blocks to certify", time.Minute, func() bool {
				return len(findBlocks()) >= 3
			})
			blocks := findBlocks()[:3]
			votes := w.requestsSince(time.Time{})
			fastestVote := time.Duration(1<<63 - 1)
			for i := 1; i < len(blocks); i++ {
				parent, child := blocks[i-1], blocks[i]
				require.Equal(t, parent.ir.Hash, child.ir.PreviousHash)
				gap := child.at.Sub(parent.at)
				t.Logf("certified execution block gap: %s", gap)
				if tc.params != nil {
					// The root sampler polls, so allow its measurement uncertainty.
					require.GreaterOrEqual(t, gap, time.Second-certSampleResolution)
				}
				for _, vote := range votes {
					if bytes.Equal(vote.blockHash, child.ir.BlockHash) {
						delay := vote.at.Sub(parent.at)
						fastestVote = min(fastestVote, delay)
						if tc.params != nil {
							require.GreaterOrEqual(t, delay, time.Second-certSampleResolution,
								"every shard signer waits, including the leader and followers")
						}
					}
				}
			}
			if tc.params == nil {
				// Root consensus can itself take over a second. Inspect when the shard voted.
				require.Less(t, fastestVote, time.Second-certSampleResolution, "the zero-default shard can vote immediately")
			}
		})
	}
}
