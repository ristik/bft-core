package consensus

import (
	"context"
	"crypto/sha256"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/handoff"
	"github.com/unicitynetwork/bft-core/core/handoff/delivery"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/internal/testutils/q3fixture"
	"github.com/unicitynetwork/bft-go-base/types"
)

func TestClosurePreparedAtRestart(t *testing.T) {
	f := q3fixture.New(t, q3fixture.Options{})
	r := openAlone(t, f, joinerIndex, func(r *q3Replica) { r.noCheckpoint = true })
	require.NoError(t, r.rt.Activate(t.Context(), r.bundle()))
	r.restart()
	m := r.manager
	require.NoError(t, m.startContext(t.Context()))
	defer m.pacemaker.Stop()
	defer m.closure.clear()
	m.closure.workers.Wait()
	want, err := m.ClosureWitness(t.Context(), 2)
	require.NoError(t, err)
	got, miss := m.closure.lookup(t.Context(), 2, sha256.Sum256(want))
	require.Empty(t, miss)
	require.Equal(t, want, got)
	got, miss = m.closure.lookup(t.Context(), 3, sha256.Sum256(want))
	require.Nil(t, got)
	require.Equal(t, "other epoch", miss)
}

func TestClosurePreparedDuringInstallation(t *testing.T) {
	f := q3fixture.New(t, q3fixture.Options{})
	r := openAlone(t, f, 0, func(r *q3Replica) { r.noCheckpoint = true })
	m := r.manager
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	defer m.closure.clear()
	defer m.pacemaker.Stop()
	sw := ownSwitch(r).(*Q3EpochSwitch)
	var during *closurePreparation
	sw.After = func(context.Context, uint64) error {
		// Still inside Install, before startContext can start a local read.
		during = m.closure.active.Load()
		return nil
	}
	captured, err := sw.Capture(ctx, 2)
	require.NoError(t, err)
	transition, ok := m.enterSwitching(1, 2, nil, captured).(*errEpochSwitch)
	require.True(t, ok)
	require.NoError(t, m.switchEpoch(ctx, transition))
	require.NotNil(t, during)
	require.Same(t, during, m.closure.active.Load())
	want, err := m.ClosureWitness(ctx, 2)
	require.NoError(t, err)
	got, miss := m.closure.lookup(ctx, 2, sha256.Sum256(want))
	require.Empty(t, miss)
	require.NotEmpty(t, got)
	require.Equal(t, want, got)
}

func TestClosureLookupStopsAtCancellationBeforeReaderReturns(t *testing.T) {
	var cache closureCache
	ctx, cancel := context.WithCancel(t.Context())
	release := make(chan struct{})
	started := make(chan struct{})
	defer func() {
		cancel()
		close(release)
		cache.workers.Wait()
		cache.clear()
	}()
	cache.prepare(ctx, 2, func(context.Context, uint64) ([]byte, error) {
		close(started)
		<-release
		return []byte("late"), nil
	})
	<-started
	wait, stop := context.WithTimeout(t.Context(), time.Second)
	defer stop()
	result := make(chan string, 1)
	go func() {
		_, miss := cache.lookup(wait, 2, sha256.Sum256([]byte("late")))
		result <- miss
	}()
	cancel()
	require.Equal(t, "not local", <-result)
	require.NoError(t, wait.Err())
}

func TestClosureLookupWaitsOnlyWithinTheBlockBudget(t *testing.T) {
	var cache closureCache
	defer cache.clear()
	data := []byte("prepared")
	hash := sha256.Sum256(data)
	_, miss := cache.lookup(t.Context(), 2, hash)
	require.Equal(t, "not started", miss)
	release := make(chan struct{})
	cache.prepare(t.Context(), 2, func(ctx context.Context, _ uint64) ([]byte, error) {
		select {
		case <-release:
			return data, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	})
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	got, miss := cache.lookup(ctx, 2, hash)
	require.Nil(t, got)
	require.Equal(t, "unfinished", miss)
	require.ErrorIs(t, ctx.Err(), context.DeadlineExceeded)
	close(release)
	got, miss = cache.lookup(t.Context(), 2, hash)
	require.Equal(t, data, got)
	require.Empty(t, miss)
}

func TestClosureMatchesExactProof(t *testing.T) {
	f := q3fixture.New(t, q3fixture.Options{SignedBy: 4})
	encode := func(f *q3fixture.Fixture) ([]byte, [32]byte) {
		w := handoffdelivery.WitnessV3{Proof: f.Proof, Body: f.Body.Encode(), Snapshot: f.Snapshot, Candidate: f.Candidate}
		raw, err := handoffdelivery.EncodeWitnessV3(w)
		require.NoError(t, err)
		id, err := handoffdelivery.WitnessV3Identity(w)
		require.NoError(t, err)
		return raw, id
	}
	local, id := encode(f)
	// The snapshot and proof share the same QC. Both signature sets
	// certify the exact same handoff under the old committee.
	delete(f.Proof.CommitQC.Signatures, f.OldNodes[3].PeerConf.ID.String())
	_, err := handoff.VerifyOldCommitProof(f.Proof, f.Old)
	require.NoError(t, err)
	remote, otherID := encode(f)
	require.Equal(t, id, otherID)
	require.NotEqual(t, local, remote)
	x, _, author, second := witnessFixture(t)
	x.closure.prepare(t.Context(), 2, func(context.Context, uint64) ([]byte, error) { return local, nil })
	x.closure.workers.Wait()
	defer x.closure.clear()
	got, miss := x.closure.lookup(t.Context(), 2, sha256.Sum256(remote))
	require.Nil(t, got)
	require.Equal(t, "other hash", miss)
	var calls atomic.Int32
	x.witnesses = func(ctx context.Context, _ [32]byte, ids []peer.ID, _ int) ([]byte, error) {
		calls.Add(1)
		if len(ids) != 1 {
			return nil, errors.New("expected one source")
		}
		if ids[0] == second {
			return remote, nil
		}
		<-ctx.Done()
		return nil, ctx.Err()
	}
	for i, data := range [][]byte{local, remote} {
		b := blockWith(author)
		b.Epoch = 2
		control := closure(1)
		control.OrderingEpoch, control.OrderingRound = b.Epoch, b.Round
		control.WitnessHash = sha256.Sum256(data)
		b.Payload.PosControls = []drctypes.PosControl{control}
		store := &heldWitnesses{m: map[[32]byte][]byte{}}
		require.NoError(t, x.fetchWitnessesWithin(t.Context(), store, b, time.Second))
		require.Equal(t, data, store.m[control.WitnessHash])
		require.EqualValues(t, i*2, calls.Load())
	}
}

func TestClosurePreparationCancellation(t *testing.T) {
	for _, supersede := range []bool{false, true} {
		var cache closureCache
		ctx, cancel := context.WithCancel(t.Context())
		started := make(chan struct{})
		old := []byte("first")
		cache.prepare(ctx, 2, func(ctx context.Context, _ uint64) ([]byte, error) {
			close(started)
			<-ctx.Done()
			return old, nil
		})
		<-started
		got, miss := cache.lookup(t.Context(), 3, sha256.Sum256(old))
		require.Nil(t, got)
		require.Equal(t, "other epoch", miss)
		if supersede {
			next := []byte("next")
			cache.prepare(t.Context(), 3, func(context.Context, uint64) ([]byte, error) { return next, nil })
			cache.workers.Wait()
			got, miss = cache.lookup(t.Context(), 3, sha256.Sum256(next))
			require.Equal(t, next, got)
			require.Empty(t, miss)
		}
		cancel()
		cache.workers.Wait()
		got, _ = cache.lookup(t.Context(), 2, sha256.Sum256(old))
		require.Nil(t, got)
		cache.clear()
	}
}

func TestClosureMissingLocalEvidence(t *testing.T) {
	x, _, author, _ := witnessFixture(t)
	x.closure.prepare(t.Context(), 2, func(context.Context, uint64) ([]byte, error) { return nil, ErrNoQ3Evidence })
	x.closure.workers.Wait()
	defer x.closure.clear()
	data := []byte("witness")
	control := closure(1)
	control.WitnessHash = sha256.Sum256(data)
	store := &heldWitnesses{m: map[[32]byte][]byte{}}
	b := blockWith(author)
	b.Epoch = 2
	control.OrderingEpoch, control.OrderingRound = b.Epoch, b.Round
	b.Payload.PosControls = []drctypes.PosControl{control}
	tb := x.trustBase.Load()
	tb.RootNodes = append(tb.RootNodes, &types.NodeInfo{NodeID: testPeer(t).String()})
	var calls atomic.Int32
	x.witnesses = func(ctx context.Context, _ [32]byte, peers []peer.ID, _ int) ([]byte, error) {
		calls.Add(1)
		<-ctx.Done()
		return nil, ctx.Err()
	}
	require.ErrorIs(t, x.fetchWitnessesWithin(t.Context(), store, b, 100*time.Millisecond), storage.ErrWitnessUnavailable)
	require.EqualValues(t, 2, calls.Load())
	require.Empty(t, store.m)
	x.witnesses = func(context.Context, [32]byte, []peer.ID, int) ([]byte, error) { return data, nil }
	require.NoError(t, x.fetchWitnessesWithin(t.Context(), store, b, time.Second))
	require.Equal(t, data, store.m[control.WitnessHash])
}
