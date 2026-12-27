package types

import (
	"math"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-go-base/types"
)

func TestShardReferenceT2TimeElapsed(t *testing.T) {
	r := ShardReference{Round: 1, Time: 100}
	require.False(t, (ShardReference{}).T2TimeElapsed(200, time.Second))
	require.False(t, r.T2TimeElapsed(99, time.Second))
	require.False(t, r.T2TimeElapsed(117, 18*time.Second))
	require.True(t, r.T2TimeElapsed(118, 18*time.Second))
	require.False(t, r.T2TimeElapsed(118, 18*time.Second+1))
	require.True(t, r.T2TimeElapsed(119, 18*time.Second+1))
	require.True(t, r.T2TimeElapsed(math.MaxUint64, math.MaxInt64))
	r.Time = math.MaxUint64 - 1
	require.False(t, r.T2TimeElapsed(math.MaxUint64, 2*time.Second))
}

func Test_ShardReference_Next(t *testing.T) {
	commits := &QuorumCert{LedgerCommitInfo: &types.UnicitySeal{RootChainRoundNumber: 7, Timestamp: 70, Epoch: 2}}
	silent := &QuorumCert{LedgerCommitInfo: &types.UnicitySeal{}}
	old := func(inherited, own bool) ShardReference {
		return ShardReference{Round: 3, Time: 30, Epoch: 1, Inherited: inherited, Own: own}
	}
	seal := func(inherited bool) ShardReference {
		return ShardReference{Round: 7, Time: 70, Epoch: 2, Inherited: inherited}
	}
	for _, tc := range []struct {
		name           string
		inherited, own bool
		qc             *QuorumCert
		want           ShardReference
	}{
		{"a commit without a change", false, false, commits, old(false, false)},
		{"the block's own change waits for the next commit", false, true, commits, old(true, false)},
		{"an earlier change is covered by the seal", true, false, commits, seal(false)},
		{"an earlier change is covered, the block's own is not", true, true, commits, seal(true)},
		{"no commit, no change", false, false, silent, old(false, false)},
		{"no commit keeps the own change open", false, true, silent, old(true, false)},
		{"no commit keeps the earlier change open", true, false, silent, old(true, false)},
		{"no commit keeps both open", true, true, silent, old(true, false)},
		{"the first block of an epoch has nothing open", true, true, nil, old(false, false)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, old(tc.inherited, tc.own).Next(tc.qc))
		})
	}
}

func Test_ReservedLeaf(t *testing.T) {
	a, b := types.ShardID{}.Split()
	entries := []ShardReferenceEntry{
		{Partition: 1, Reference: ShardReference{Round: 3, Time: 30, Epoch: 1}},
		{Partition: 2, Shard: a, Reference: ShardReference{Round: 4, Time: 40, Epoch: 1, Own: true}},
		{Partition: 2, Shard: b},
	}
	leaf, err := ReservedLeaf(nil, entries)
	require.NoError(t, err)
	require.Equal(t, LeaderPartition, leaf.Partition)

	t.Run("the order given does not matter", func(t *testing.T) {
		reversed := slices.Clone(entries)
		slices.Reverse(reversed)
		got, err := ReservedLeaf(nil, reversed)
		require.NoError(t, err)
		require.Equal(t, leaf, got)
	})
	t.Run("every field is bound", func(t *testing.T) {
		for i, change := range []func(*ShardReferenceEntry){
			func(e *ShardReferenceEntry) { e.Partition = 9 },
			func(e *ShardReferenceEntry) { e.Shard, _ = b.Split() },
			func(e *ShardReferenceEntry) { e.Reference.Round++ },
			func(e *ShardReferenceEntry) { e.Reference.Time++ },
			func(e *ShardReferenceEntry) { e.Reference.Epoch++ },
			func(e *ShardReferenceEntry) { e.Reference.Inherited = true },
			func(e *ShardReferenceEntry) { e.Reference.Own = !e.Reference.Own },
		} {
			changed := slices.Clone(entries)
			change(&changed[1])
			got, err := ReservedLeaf(nil, changed)
			require.NoError(t, err)
			require.NotEqual(t, leaf.ShardTreeRoot, got.ShardTreeRoot, "change %d", i)
		}
		got, err := ReservedLeaf(nil, entries[:2])
		require.NoError(t, err)
		require.NotEqual(t, leaf.ShardTreeRoot, got.ShardTreeRoot, "a missing entry")
	})
	t.Run("a leader state is bound beside the entries and never alone looks the same", func(t *testing.T) {
		leader, err := NewLeaderState(make([]byte, 32), 1, 2, 4, 2)
		require.NoError(t, err)
		bare, err := leader.Digest()
		require.NoError(t, err)
		with, err := ReservedLeaf(leader, entries)
		require.NoError(t, err)
		require.NotEqual(t, leaf.ShardTreeRoot, with.ShardTreeRoot)
		only, err := ReservedLeaf(leader, nil)
		require.NoError(t, err)
		require.NotEqual(t, bare, only.ShardTreeRoot)
	})
	t.Run("two entries of one shard are refused", func(t *testing.T) {
		_, err := ReservedLeaf(nil, append(slices.Clone(entries), entries[0]))
		require.ErrorIs(t, err, ErrShardReference)
	})
	t.Run("a block with neither has no leaf", func(t *testing.T) {
		got, err := ReservedLeaf(nil, nil)
		require.NoError(t, err)
		require.Nil(t, got)
	})
}
