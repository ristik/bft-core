package consensus

import (
	"context"
	"crypto/sha256"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
)

func recoveryAnswerFixture(t *testing.T) (*ConsensusManager, *recoveryAnswer, []byte) {
	t.Helper()
	cluster := newAnchorCluster(t)
	cm := latchProbe(t, cluster)
	state := cluster.pastTheFirstSuccessor()
	block := state.Pending[len(state.Pending)-1]
	raw := []byte("control witness")
	block.Payload.PosControls = []drctypes.PosControl{validControl(block, sha256.Sum256(raw))}
	_, err := cm.recovery.Set(&drctypes.QuorumCert{VoteInfo: &drctypes.RoundInfo{RoundNumber: block.Round, ParentRoundNumber: block.Round - 1, Epoch: block.Epoch}})
	require.NoError(t, err)
	t.Cleanup(func() { cm.recovery.Clear() })
	peers := cm.witnessPeers(block)
	require.NotEmpty(t, peers)
	return cm, &recoveryAnswer{state: state, sender: peers[len(peers)-1], done: make(chan error, 1)}, raw
}

func TestRecoveryFetchKeepsTheLoopAvailable(t *testing.T) {
	cm, a, raw := recoveryAnswerFixture(t)
	started := make(chan peer.ID, 1)
	release := make(chan struct{})
	cm.witnesses = func(ctx context.Context, _ [32]byte, peers []peer.ID, _ int) ([]byte, error) {
		started <- peers[0]
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-release:
			return raw, nil
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	require.NoError(t, cm.acceptAnswer(ctx, a))
	select {
	case id := <-started:
		require.Equal(t, a.sender, id)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	require.Same(t, a, cm.recovery.active)
	require.NoError(t, cm.acceptAnswer(ctx, &recoveryAnswer{state: a.state, done: make(chan error, 1)}))
	require.Nil(t, cm.recovery.waiting)
	require.False(t, cm.blockStore().HasWitness(sha256.Sum256(raw)))
	close(release)
	select {
	case err := <-cm.recovery.results():
		require.ErrorContains(t, cm.finishFetch(ctx, err), "recovery state validation failed")
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	require.Nil(t, cm.recovery.active)
	require.False(t, cm.blockStore().HasWitness(sha256.Sum256(raw)))
}

func TestRecoveryFetchRechecksTheTarget(t *testing.T) {
	cm, a, raw := recoveryAnswerFixture(t)
	cm.witnesses = func(context.Context, [32]byte, []peer.ID, int) ([]byte, error) { return raw, nil }
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	require.NoError(t, cm.acceptAnswer(ctx, a))
	target := cm.recovery.ToRound() + 1
	require.NoError(t, cm.safety.storage.SetHighestQcRound(target, target+1))
	_, err := cm.recovery.Set(&drctypes.QuorumCert{VoteInfo: &drctypes.RoundInfo{RoundNumber: target, ParentRoundNumber: target - 1, Epoch: a.state.CommittedHead.Block.Epoch}})
	require.NoError(t, err)
	select {
	case err := <-cm.recovery.results():
		require.ErrorContains(t, cm.finishFetch(ctx, err), "state has no data block")
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	require.Equal(t, target, cm.recovery.ToRound())
	require.False(t, cm.blockStore().HasWitness(sha256.Sum256(raw)))
}

func TestRecoveryFetchEndsWithItsContext(t *testing.T) {
	cm, a, _ := recoveryAnswerFixture(t)
	cm.witnesses = func(ctx context.Context, _ [32]byte, _ []peer.ID, _ int) ([]byte, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	require.NoError(t, cm.acceptAnswer(ctx, a))
	done := cm.recovery.results()
	cm.recovery.Clear()
	require.Nil(t, cm.recovery.results())
	select {
	case err := <-done:
		require.ErrorIs(t, err, context.Canceled)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	require.Empty(t, cm.recovery.cached.data)
}

func TestRecoveryFetchUsesOnlySelectedBlocks(t *testing.T) {
	cm, a, raw := recoveryAnswerFixture(t)
	cm.witnesses = func(context.Context, [32]byte, []peer.ID, int) ([]byte, error) { return raw, nil }
	a.batch.store = cm.blockStore()
	replay := &storage.RecoveryReplay{State: &abdrc.StateMsg{CommittedHead: a.state.CommittedHead}}
	pull, err := cm.preparePull(a, replay, nil)
	require.NoError(t, err)
	require.Nil(t, pull)
}

func TestRecoveryFetchSharesOneDeadlineAcrossPeers(t *testing.T) {
	cm, a, raw := recoveryAnswerFixture(t)
	cm.witnesses = func(ctx context.Context, _ [32]byte, peers []peer.ID, _ int) ([]byte, error) {
		require.GreaterOrEqual(t, len(peers), 2)
		deadline, ok := ctx.Deadline()
		require.True(t, ok)
		// The first source spends the budget. A late reply from another
		// source cannot turn the expired request into a successful one.
		<-ctx.Done()
		require.False(t, time.Now().Before(deadline))
		return raw, nil
	}
	a.batch.store = cm.blockStore()
	pull, err := cm.preparePull(a, &storage.RecoveryReplay{State: a.state}, nil)
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
	defer cancel()
	require.ErrorIs(t, pull(ctx), context.DeadlineExceeded)
	require.Empty(t, a.batch.data)
}
