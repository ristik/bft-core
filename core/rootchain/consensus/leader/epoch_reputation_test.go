package leader

import (
	"bytes"
	"math"
	"testing"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-go-base/types"

	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	test "github.com/unicitynetwork/bft-core/internal/testutils/peer"
)

var erGenesis = bytes.Repeat([]byte{7}, 32)

func erNodes(t *testing.T, weights ...uint64) []*types.NodeInfo {
	t.Helper()
	ids := test.GeneratePeerIDs(t, len(weights))
	nodes := make([]*types.NodeInfo, len(weights))
	for i := range weights {
		nodes[i] = &types.NodeInfo{NodeID: ids[i].String(), Stake: weights[i]}
	}
	return nodes
}

func erSelector(t *testing.T, nodes []*types.NodeInfo, start, quorum uint64, head *LeaderHead) *EpochReputation {
	t.Helper()
	e, err := NewEpochReputation(erGenesis, 2, start, quorum, nodes, func() (LeaderHead, error) { return *head, nil })
	require.NoError(t, err)
	return e
}

func erRing(t *testing.T, n, start uint64, records ...rctypes.LeaderRecord) *rctypes.LeaderState {
	t.Helper()
	s, err := rctypes.NewLeaderState(erGenesis, 2, start, n, start)
	require.NoError(t, err)
	for _, r := range records {
		s, err = s.Next(r.Round, r.Voters, 1)
		require.NoError(t, err)
	}
	return s
}

func TestEpochReputationParameters(t *testing.T) {
	require.EqualValues(t, 4, RecoveryRun)
	require.EqualValues(t, 256, RecoverySpacing)
}

// Only a run's first slot: rev's binding note 2 leaves T2 timeouts out of exactly that proposal.
func TestEpochReputationRecoveryRunStart(t *testing.T) {
	head := LeaderHead{Round: 99}
	e := erSelector(t, erNodes(t, 1, 1, 1, 1, 1), 100, 4, &head) // D = 24
	first := uint64(100 + 24 + RecoverySpacing - RecoveryRun)
	for _, r := range []uint64{99, 100, 123, 124, first - 1, first + 1, first + 3, first + 4} {
		require.False(t, e.RecoveryRunStart(r), r)
	}
	require.True(t, e.RecoveryRunStart(first))
	require.True(t, e.RecoveryRunStart(first+RecoverySpacing))
}

func TestEpochReputationBootstrapIsTheFullCommittee(t *testing.T) {
	nodes := erNodes(t, 1, 1, 1, 1, 1)
	head := LeaderHead{Round: 99}
	e := erSelector(t, nodes, 100, 4, &head)
	ids := sortedIDs(t, nodes)
	// Model order for epoch 2, including the partial final bootstrap cycle.
	want := []int{0, 4, 1, 2, 3, 0, 4, 3, 1, 2, 0, 1, 3, 4, 2, 4, 2, 3, 1, 0, 4, 1, 2, 0}
	for x, i := range want {
		got, err := e.GetLeaderForRound(100 + uint64(x))
		require.NoError(t, err, x)
		require.Equal(t, ids[i], got, x)
	}
	_, err := e.GetLeaderForRound(99)
	require.ErrorIs(t, err, ErrBeforeStart)
	_, err = e.GetLeaderForRound(124)
	require.NoError(t, err)
}

func TestEpochReputationRecoveryRunsAreDistributed(t *testing.T) {
	nodes := erNodes(t, 1, 1, 1, 1, 1)
	head := LeaderHead{Round: 99}
	e := erSelector(t, nodes, 100, 4, &head)
	first := uint64(100 + 24)
	var runs []peer.ID
	for period := uint64(0); period < 6; period++ {
		base := first + period*RecoverySpacing
		// Without samples, ordinary rounds use the full table.
		for _, r := range []uint64{base, base + RecoverySpacing - RecoveryRun - 1} {
			_, err := e.GetLeaderForRound(r)
			require.NoError(t, err, "round %d", r)
		}
		runStart := base + RecoverySpacing - RecoveryRun
		l, err := e.GetLeaderForRound(runStart)
		require.NoError(t, err, "a recovery run needs no history")
		for i := uint64(1); i < RecoveryRun; i++ {
			got, err := e.GetLeaderForRound(runStart + i)
			require.NoError(t, err)
			require.Equal(t, l, got, "four consecutive rounds of one member")
		}
		runs = append(runs, l)
	}
	require.Equal(t, runs[0], runs[5], "n*S covers every member and repeats")
	seen := map[peer.ID]bool{}
	for _, l := range runs[:5] {
		seen[l] = true
	}
	require.Len(t, seen, 5, "every member has a run")
	for i, n := range sortedIDs(t, nodes) {
		require.Equal(t, n, runs[i], "in canonical order")
	}
}

func sortedIDs(t *testing.T, nodes []*types.NodeInfo) []peer.ID {
	t.Helper()
	w, err := NewWeighted(1, nodes)
	require.NoError(t, err)
	return w.members
}

func TestEpochReputationRecoveryLeadershipIgnoresHistory(t *testing.T) {
	nodes := erNodes(t, 1, 1, 1, 1, 1)
	start := uint64(100)
	run := start + 24 + RecoverySpacing - RecoveryRun
	head := LeaderHead{Round: 99}
	e := erSelector(t, nodes, start, 4, &head)
	without, err := e.GetLeaderForRound(run)
	require.NoError(t, err)
	head = LeaderHead{Round: run - 1, State: erRing(t, 5, start, rctypes.LeaderRecord{Round: run - 24 - 1, Voters: []byte{0b01111}})}
	with, err := e.GetLeaderForRound(run)
	require.NoError(t, err)
	require.Equal(t, without, with, "local availability must not change a leader")
}

func TestEpochReputationUpdateIsBenign(t *testing.T) {
	head := LeaderHead{Round: 99}
	e := erSelector(t, erNodes(t, 1, 1, 1, 1), 100, 3, &head)
	require.NoError(t, e.Update(nil, 5000, nil), "missing history belongs to the lookup, never to Update")
	require.NoError(t, e.UpdateWithTrustBase(nil, 5000))
}

func TestEpochReputationConstructionRefusals(t *testing.T) {
	nodes := erNodes(t, 1, 1, 1, 1)
	head := func() (LeaderHead, error) { return LeaderHead{}, nil }
	_, err := NewEpochReputation(erGenesis, 2, 100, 3, nodes, nil)
	require.ErrorIs(t, err, ErrInvalidSample)
	_, err = NewEpochReputation(erGenesis[:31], 2, 100, 3, nodes, head)
	require.ErrorIs(t, err, ErrInvalidSample)
	_, err = NewEpochReputation(erGenesis, 2, 100, 0, nodes, head)
	require.ErrorIs(t, err, ErrInvalidSample)
	_, err = NewEpochReputation(erGenesis, 2, 0, 3, nodes, head)
	require.ErrorIs(t, err, ErrInvalidStart)
	_, err = NewEpochReputation(erGenesis, 2, 100, 3, nil, head)
	require.ErrorIs(t, err, ErrNoMembers)
	_, err = NewEpochReputation(erGenesis, 2, math.MaxUint64-1, 3, nodes, head)
	require.ErrorIs(t, err, ErrInvalidStart, "start + D overflows")
}

func bitmapOf(mask uint, n uint64) []byte {
	out := make([]byte, (n+7)/8)
	for i := uint64(0); i < n; i++ {
		if mask&(1<<i) != 0 {
			out[i/8] |= 1 << (i % 8)
		}
	}
	return out
}
