package archivewiring

import (
	"context"
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/archive"
	"github.com/unicitynetwork/bft-core/core/shardnode"
	"github.com/unicitynetwork/bft-core/internal/testutils/epochclock"
)

func TestFourWeekCatchUpJoinsWith20224BlocksOfMarginAndStopsAt262144(t *testing.T) {
	require.EqualValues(t, 241_920, epochclock.Blocks)
	require.EqualValues(t, 20_224, MaxPlanBlocks-epochclock.Blocks)
	hash := func(height uint64) [32]byte {
		var h [32]byte
		h[0] = 1
		binary.BigEndian.PutUint64(h[24:], height)
		return h
	}
	for _, tc := range []struct {
		name string
		gap  uint64
	}{
		{"28 days at one finalized block per ten seconds", epochclock.Blocks},
		{"262144 blocks are inclusive", MaxPlanBlocks},
		{"262145 blocks require restore", MaxPlanBlocks + 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// The production walker receives locator entries representing records already verified and retained locally.
			const base = uint64(400_000)
			anchor := hash(base)
			p, err := NewArchivePlan(shardnode.BlockRef{Number: base, Hash: anchor[:], StateRoot: anchor[:]}, hash(base+tc.gap))
			require.NoError(t, err)
			source := &RecoverySource{}
			fetch := func(_ context.Context, q archive.Request, stop [32]byte, max int) ([]verifiedRecord, error) {
				require.Equal(t, anchor, stop)
				start := binary.BigEndian.Uint64(q.BlockHash[24:])
				require.Equal(t, base+tc.gap-uint64(p.Walked()), start)
				batch := make([]verifiedRecord, 0, max)
				for h := start; h > base && len(batch) < max; h-- {
					current, parent := hash(h), hash(h-1)
					batch = append(batch, verifiedRecord{local: true, entry: shardnode.JournalFetchEntry{
						Block: shardnode.Block{Number: h, Hash: current[:], ParentHash: parent[:]},
					}})
				}
				return batch, nil
			}
			err = source.extend(context.Background(), p, far(), fetch)
			if tc.gap > MaxPlanBlocks {
				require.ErrorIs(t, err, errArchivePlanLimit)
				require.False(t, p.Joined())
			} else {
				require.NoError(t, err)
				require.True(t, p.Joined())
				n, ok := p.Remaining(anchor[:])
				require.True(t, ok)
				require.EqualValues(t, tc.gap, n)
			}
			require.EqualValues(t, min(tc.gap, MaxPlanBlocks), p.Walked())
		})
	}
}
