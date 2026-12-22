package leader

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/require"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-go-base/types"
)

func TestSilentRecoveryOwner(t *testing.T) {
	const n, start = 16, 100
	nodes := erNodes(t, slices.Repeat([]uint64{1}, n)...)
	var head LeaderHead
	e := erSelector(t, nodes, start, 11, &head)
	// Five absent owners, including rank 15 in the second bitmap byte.
	const rank = 15
	run := uint64(start) + e.lag + (rank+1)*RecoverySpacing - RecoveryRun
	history := func(last uint64, count int) LeaderHead {
		var rows []rctypes.LeaderRecord
		for i := count; i > 0; i-- {
			rows = append(rows, rctypes.LeaderRecord{Round: last + 1 - uint64(i), Voters: []byte{0xff, 0x07}})
		}
		return LeaderHead{Round: last, State: erRing(t, n, start, rows...)}
	}
	head = history(run-3, 2*n)
	for r := run - 2; r <= run+4; r++ {
		require.Equal(t, r >= run-1 && r <= run+3, e.SilentRecoveryOwner(r), r)
	}
	// A covered checkpoint with 31 sampled QCs plus empty markers is short.
	head = history(run-3, 2*n-1)
	require.False(t, e.SilentRecoveryOwner(run))
	head = history(run-e.lag, 2*n)
	require.True(t, e.SilentRecoveryOwner(run))
	require.False(t, e.SilentRecoveryOwner(run+1), "the cutoff has overtaken the last commit")
	require.False(t, e.SilentRecoveryOwner(run+RecoverySpacing*n), "no help from stale history even a rotation later")
	owner, err := e.GetLeaderForRound(run + 1)
	require.NoError(t, err)
	require.Equal(t, e.members[rank], owner)

	// A single appearance anywhere in the ring, even after the cutoff,
	// cancels the hint. Two readers can differ in timing but agree on the leader.
	head = history(run-3, 2*n+1)
	for _, index := range []int{1, len(head.State.Records) - 1} {
		other := LeaderHead{Round: head.Round, State: head.State.Clone()}
		other.State.Records[index].Voters[1] = 0xff
		peer := erSelector(t, nodes, start, 11, &other)
		require.True(t, e.SilentRecoveryOwner(run))
		require.False(t, peer.SilentRecoveryOwner(run))
		got, err := peer.GetLeaderForRound(run)
		require.NoError(t, err)
		require.Equal(t, owner, got)
	}
	// A restart uses only restored committed history, with no local streak.
	raw, err := types.Cbor.Marshal(head.State)
	require.NoError(t, err)
	var restored rctypes.LeaderState
	require.NoError(t, types.Cbor.Unmarshal(raw, &restored))
	reopened := erSelector(t, nodes, start, 11, &LeaderHead{Round: head.Round, State: &restored})
	require.True(t, reopened.SilentRecoveryOwner(run))
	head.Sealed = true
	require.False(t, e.SilentRecoveryOwner(run))
	head.Sealed = false
	head.State.Epoch++
	require.False(t, e.SilentRecoveryOwner(run))
	head.State = nil
	require.False(t, e.SilentRecoveryOwner(run))
}

func TestSilentRecoveryOwnersReturnTogether(t *testing.T) {
	const n, start = 16, 100
	var head LeaderHead
	e := erSelector(t, erNodes(t, slices.Repeat([]uint64{1}, n)...), start, 11, &head)
	for index := 11; index < n; index++ {
		r := start + e.lag + uint64(index+1)*RecoverySpacing - RecoveryRun
		ring := erRing(t, n, start)
		var err error
		for at := r - 36; at <= r-4; at++ {
			ring, err = ring.Next(at, []byte{0xff, 0x07})
			require.NoError(t, err)
		}
		head = LeaderHead{Round: r - 4, State: ring}
		require.True(t, e.SilentRecoveryOwner(r-1))
		// The next QC includes all five returners, with five different voters away.
		head.State, err = ring.Next(r-3, []byte{0xe0, 0xff})
		require.NoError(t, err)
		head.Round = r - 3
		require.False(t, e.SilentRecoveryOwner(r-1))
		require.False(t, e.SilentRecoveryOwner(r))
	}
}
