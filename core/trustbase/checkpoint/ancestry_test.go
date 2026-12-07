package checkpoint_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/encoding/word"
	"github.com/unicitynetwork/bft-core/core/trustbase/checkpoint"
)

// linkedChain is a real header chain of heights first..first+n-1 with parent links, so the ancestry check sees what an EVM node would give.
func linkedChain(t *testing.T, first, n uint64) []checkpoint.Header {
	t.Helper()
	headers := make([]checkpoint.Header, n)
	parent := rep(0x70)
	for i := range n {
		raw := headerWithParent(parent, rep(byte(0x40+i)), first+i, blockTime+i)
		h, err := checkpoint.HeaderFromRLP(raw)
		require.NoError(t, err)
		headers[i] = h
		parent = h.Hash[:]
	}
	return headers
}

func TestAncestryLinksTheSegmentOrNamesWhatIsWrong(t *testing.T) {
	ctx := context.Background()
	headers := linkedChain(t, 100, 11) // 100..110
	src, err := checkpoint.NewBatchSource(headers)
	require.NoError(t, err)
	from, to := headers[10], headers[0]

	got, err := checkpoint.CheckSegment(ctx, from, to, src, checkpoint.SegmentLimits{})
	require.NoError(t, err)
	require.True(t, got.Linked)
	require.False(t, got.Incomplete)
	require.Equal(t, uint64(9), got.Scanned, "the intervening headers, not the boundary")

	// the same block at both ends
	got, err = checkpoint.CheckSegment(ctx, from, from, src, checkpoint.SegmentLimits{})
	require.NoError(t, err)
	require.True(t, got.Linked)
	require.Zero(t, got.Scanned)

	// a same-height fork inside the segment: height 105 is another block
	forked := append([]checkpoint.Header(nil), headers...)
	forkRaw := headerWithParent(rep(0x71), rep(0x41), 105, blockTime+5)
	fork, err := checkpoint.HeaderFromRLP(forkRaw)
	require.NoError(t, err)
	forked[5] = fork
	forkSrc, err := checkpoint.NewBatchSource(forked)
	require.NoError(t, err)
	got, err = checkpoint.CheckSegment(ctx, from, to, forkSrc, checkpoint.SegmentLimits{})
	require.NoError(t, err)
	require.False(t, got.Linked)
	require.False(t, got.Incomplete)
	require.Contains(t, got.Reason, "a different branch at height 105")

	// a sparse or pruned source: the bytes are missing, which is neither linked nor a fork
	pruned := append(append([]checkpoint.Header(nil), headers[:3]...), headers[4:]...)
	prunedSrc, err := checkpoint.NewBatchSource(pruned)
	require.NoError(t, err)
	got, err = checkpoint.CheckSegment(ctx, from, to, prunedSrc, checkpoint.SegmentLimits{})
	require.NoError(t, err)
	require.False(t, got.Linked)
	require.True(t, got.Incomplete)
	require.Contains(t, got.Reason, "the link to the boundary is unverified because bytes are missing")
	require.Contains(t, got.Reason, "does not establish that M was certified or imported")

	// a segment longer than the bound is incomplete, not linked
	got, err = checkpoint.CheckSegment(ctx, from, to, src, checkpoint.SegmentLimits{MaxHeaders: 3})
	require.NoError(t, err)
	require.False(t, got.Linked)
	require.True(t, got.Incomplete)
	require.Contains(t, got.Reason, "longer than the bound")

	// two commitments to the same header at equal heights: one block
	other := checkpoint.Header{Hash: from.Hash, Number: from.Number}
	got, err = checkpoint.CheckSegment(ctx, from, other, src, checkpoint.SegmentLimits{})
	require.NoError(t, err)
	require.True(t, got.Linked)

	// the endpoints themselves cannot be what was asked
	_, err = checkpoint.CheckSegment(ctx, to, from, src, checkpoint.SegmentLimits{})
	require.ErrorIs(t, err, checkpoint.ErrAncestry)
	_, err = checkpoint.CheckSegment(ctx, from, to, nil, checkpoint.SegmentLimits{})
	require.ErrorIs(t, err, checkpoint.ErrAncestry)

	// a source that fails for another reason than missing bytes fails the check
	failing := checkpoint.HeaderSourceFunc(func(context.Context, uint64) (checkpoint.Header, error) {
		return checkpoint.Header{}, errors.New("connection reset")
	})
	_, err = checkpoint.CheckSegment(ctx, from, to, failing, checkpoint.SegmentLimits{})
	require.ErrorContains(t, err, "connection reset")

	// a cancelled audit stops at once
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	_, err = checkpoint.CheckSegment(cancelled, from, to, src, checkpoint.SegmentLimits{})
	require.ErrorIs(t, err, context.Canceled)
}

// The shared vectors' ancestry section is this check, so a second implementation of it can be compared byte for byte.
func TestAncestryReplaysTheSharedVectors(t *testing.T) {
	file, err := os.ReadFile(vectorsFile)
	require.NoError(t, err)
	var v vectors
	require.NoError(t, json.Unmarshal(file, &v))
	require.NotEmpty(t, v.Ancestry)
	for _, c := range v.Ancestry {
		t.Run(c.Name, func(t *testing.T) {
			boundary, err := checkpoint.HeaderFromRLP(unhx(t, c.Boundary))
			require.NoError(t, err)
			recent, err := checkpoint.HeaderFromRLP(unhx(t, c.Recent))
			require.NoError(t, err)
			headers := make([]checkpoint.Header, 0, len(c.Between))
			for _, raw := range c.Between {
				h, err := checkpoint.HeaderFromRLP(unhx(t, raw))
				require.NoError(t, err)
				headers = append(headers, h)
			}
			src, err := checkpoint.NewBatchSource(headers)
			require.NoError(t, err)
			got, err := checkpoint.CheckSegment(t.Context(), recent, boundary, src, checkpoint.SegmentLimits{})
			require.NoError(t, err)
			require.Equal(t, c.Linked, got.Linked, got.Reason)
		})
	}
}

// A source that answers one height with two blocks cannot be used: the caller must see the fork, not a silent choice.
func TestBatchSourceRefusesTwoHeadersOfOneHeight(t *testing.T) {
	a, b := checkpoint.Header{Number: 7, Hash: word.Keccak([]byte("a"))}, checkpoint.Header{Number: 7, Hash: word.Keccak([]byte("b"))}
	_, err := checkpoint.NewBatchSource([]checkpoint.Header{a, b})
	require.ErrorIs(t, err, checkpoint.ErrAncestry)
	src, err := checkpoint.NewBatchSource([]checkpoint.Header{a, a, {Number: 8, Hash: word.Keccak([]byte("c"))}})
	require.NoError(t, err)
	low, high, n := src.Span()
	require.Equal(t, []uint64{7, 8}, []uint64{low, high})
	require.Equal(t, 2, n)
	_, err = src.Header(t.Context(), 9)
	require.ErrorIs(t, err, checkpoint.ErrMissing)
}
