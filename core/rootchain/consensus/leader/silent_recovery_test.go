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
	// Enough samples, but the first retained record is one round too late.
	cutoff := run - e.lag
	head = history(run-3, 2*n+1)
	head.State.Records = head.State.Records[1:]
	head.State.Records[0].Round = cutoff + 1
	_, err := head.State.Select(cutoff, head.Round, false)
	require.ErrorIs(t, err, rctypes.ErrHistoryRefused)
	require.False(t, e.SilentRecoveryOwner(run))
	head.State.Records[0].Round = cutoff
	require.True(t, e.SilentRecoveryOwner(run))
	// Each ring is well formed but belongs to a different assignment.
	for _, change := range []func(*rctypes.LeaderState){
		func(s *rctypes.LeaderState) { s.Start++ },
		func(s *rctypes.LeaderState) { s.Genesis[0] ^= 1 },
		func(s *rctypes.LeaderState) {
			s.Members--
			s.Lag, err = rctypes.LeaderLag(s.Members)
			require.NoError(t, err)
			// Rank 15 wraps to zero in the smaller committee. Keep both absent.
			for _, row := range s.Records {
				if len(row.Voters) > 0 {
					row.Voters[0], row.Voters[1] = 0xfe, 0x0f
				}
			}
		},
	} {
		head = history(run-3, 2*n)
		change(head.State)
		require.NoError(t, head.State.Valid())
		require.False(t, e.SilentRecoveryOwner(run))
	}
	// Age is measured in the current round, including the collection round.
	// A five-round gap starting at age four fits exactly. One round older
	// at entry restores the full timeout in the last slot of the same run.
	for r := run - 1; r <= run+3; r++ {
		head = history(r-8, 2*n)
		require.True(t, e.SilentRecoveryOwner(r), r)
		head = history(r-9, 2*n)
		require.False(t, e.SilentRecoveryOwner(r), r)
	}
	head = history(run-6, 2*n)
	require.True(t, e.SilentRecoveryOwner(run+2))
	require.False(t, e.SilentRecoveryOwner(run+3))
	head = history(run-e.lag, 2*n)
	require.False(t, e.SilentRecoveryOwner(run+1), "the cutoff has overtaken the last commit")
	require.False(t, e.SilentRecoveryOwner(run+RecoverySpacing*n), "no help from stale history even a rotation later")
	owner, err := e.GetLeaderForRound(run + 1)
	require.NoError(t, err)
	require.Equal(t, e.members[rank], owner)

	// Two extra records are now retained beyond the existing hint window.
	head = history(run-3, 4*n+7)
	head.State.Records[0].Voters[1] = 0xff
	require.True(t, e.SilentRecoveryOwner(run), "older history must not change the hint")
	head.State.Records[2].Voters[1] = 0xff
	require.False(t, e.SilentRecoveryOwner(run), "the existing floor still counts")

	// A single appearance anywhere in that window, even after the cutoff,
	// cancels the hint. Two readers can differ in timing but agree on the leader.
	head = history(run-3, 2*n+1)
	for _, index := range []int{2, len(head.State.Records) - 1} {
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
	const start = 100
	for _, tc := range []struct {
		n, quorum     int
		before, after []byte
	}{
		{10, 7, []byte{0x7f, 0}, []byte{0xf8, 3}},
		{16, 11, []byte{0xff, 7}, []byte{0xe0, 0xff}},
	} {
		var head LeaderHead
		e := erSelector(t, erNodes(t, slices.Repeat([]uint64{1}, tc.n)...), start, uint64(tc.quorum), &head)
		for index := tc.quorum; index < tc.n; index++ {
			r := start + e.lag + uint64(index+1)*RecoverySpacing - RecoveryRun
			ring := erRing(t, uint64(tc.n), start)
			var err error
			for at := r - uint64(2*tc.n) - 3; at <= r-4; at++ {
				ring, err = ring.Next(at, tc.before, 1)
				require.NoError(t, err)
			}
			head = LeaderHead{Round: r - 4, State: ring}
			require.True(t, e.SilentRecoveryOwner(r-1))
			// The next QC includes all returners as an equal number leave.
			head.State, err = ring.Next(r-3, tc.after, 1)
			require.NoError(t, err)
			head.Round = r - 3
			require.False(t, e.SilentRecoveryOwner(r-1))
			require.False(t, e.SilentRecoveryOwner(r))
		}
	}
}
