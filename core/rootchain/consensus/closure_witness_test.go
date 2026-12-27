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
	require.Equal(t, want, m.closure.lookup(2, sha256.Sum256(want)))
	require.Nil(t, m.closure.lookup(3, sha256.Sum256(want)))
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
		require.Nil(t, cache.lookup(2, sha256.Sum256(old)))
		if supersede {
			next := []byte("next")
			cache.prepare(t.Context(), 3, func(context.Context, uint64) ([]byte, error) { return next, nil })
			cache.workers.Wait()
			require.Equal(t, next, cache.lookup(3, sha256.Sum256(next)))
		}
		cancel()
		cache.workers.Wait()
		require.Nil(t, cache.lookup(2, sha256.Sum256(old)))
		cache.clear()
	}
}

func TestClosureMissingLocalEvidence(t *testing.T) {
	x, _, author, other := witnessFixture(t)
	x.closure.prepare(t.Context(), 2, func(context.Context, uint64) ([]byte, error) { return nil, ErrNoQ3Evidence })
	x.closure.workers.Wait()
	defer x.closure.clear()
	data := []byte("witness")
	control := closure(1)
	control.WitnessHash = sha256.Sum256(data)
	store := &heldWitnesses{m: map[[32]byte][]byte{}}
	var active, peak atomic.Int32
	fetch := func(ctx context.Context, _ [32]byte, peers []peer.ID, _ int) ([]byte, error) {
		n := active.Add(1)
		defer active.Add(-1)
		if n > peak.Load() {
			peak.Store(n)
		}
		if peers[0] == author {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return []byte("different"), nil
	}
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	require.ErrorIs(t, pullClosure(ctx, fetch, store, control, []peer.ID{author, other, testPeer(t)}), storage.ErrWitnessUnavailable)
	require.EqualValues(t, 0, active.Load())
	require.LessOrEqual(t, peak.Load(), int32(2))
	require.Empty(t, store.m)
}
