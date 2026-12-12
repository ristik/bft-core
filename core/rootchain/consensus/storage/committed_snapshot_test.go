package storage

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	rcnet "github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-go-base/types"
)

func TestCommittedSnapshot(t *testing.T) {
	store := profileStore(t)
	tree := store.tree()
	check := func(round uint64) {
		t.Helper()
		want, err := store.GetState()
		require.NoError(t, err)
		require.Equal(t, round, want.CommittedHead.Block.Round)
		type result struct {
			state *rcnet.StateMsg
			err   error
			round uint64
		}
		done := make(chan result, 1)
		tree.m.Lock()
		defer tree.m.Unlock()
		go func() {
			state, err := store.GetStatusState()
			_, at := store.CheckpointView().CommittedPosition()
			done <- result{state, err, at}
		}()
		select {
		case got := <-done:
			require.NoError(t, got.err)
			require.Equal(t, want, got.state)
			require.Equal(t, round, got.round)
		case <-time.After(10 * time.Second):
			t.Fatal("status read waited for the block tree lock")
		}
	}
	check(1)
	block := addProfileBlock(t, store, 2, nil)
	for round := uint64(2); round <= 4; round++ {
		pending := addProfileBlock(t, store, round+1, nil)
		_, err := tree.Commit(&rctypes.QuorumCert{
			VoteInfo:         &rctypes.RoundInfo{RoundNumber: round + 1, ParentRoundNumber: round, Epoch: 1},
			LedgerCommitInfo: &types.UnicitySeal{Version: 1, RootChainRoundNumber: round, Hash: block.RootHash},
		})
		require.NoError(t, err)
		check(round)
		block = pending
	}

	// Consensus recovery still sees work since the last durable commit.
	addProfileBlock(t, store, 6, nil)
	snapshot, err := store.GetStatusState()
	require.NoError(t, err)
	live, err := store.GetState()
	require.NoError(t, err)
	require.Len(t, snapshot.Pending, 1)
	require.Len(t, live.Pending, 2)
}
