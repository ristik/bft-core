package gettrustbase

import (
	"context"
	"errors"
	"testing"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-go-base/types"

	"github.com/unicitynetwork/bft-core/core/keyvaluedb"
	"github.com/unicitynetwork/bft-core/core/keyvaluedb/memorydb"
	"github.com/unicitynetwork/bft-core/core/trustbase"
	"github.com/unicitynetwork/bft-core/core/trustbase/store"
)

func pinnedStore(t *testing.T, db keyvaluedb.KeyValueDB, es []*types.RootTrustBaseV2, at int) *utbstore.Store {
	b := raw(t, es)[at-1]
	s, err := utbstore.OpenPinned(db, es[0], idOf(t, es[0]), utbstore.Pin{Epoch: uint64(at), EntryID: idOf(t, es[at-1]), Entry: b})
	require.NoError(t, err)
	return s
}

// recording remembers every request a fetcher saw.
type recording struct {
	inner Fetcher
	seen  []*Request
}

func (r *recording) Page(ctx context.Context, id peer.ID, req *Request) (*types.TrustBaseResponse, [][]byte, error) {
	r.seen = append(r.seen, req)
	return r.inner.Page(ctx, id, req)
}

func TestSyncFromThePinForwardOnly(t *testing.T) {
	es := chain(t, nodes(t, 4), 20) // epochs 1..21
	src := direct{"a": newServer(t, store(t, es, 20), Config{})}
	rec := &recording{inner: src}
	sink := pinnedStore(t, memorydb.New(), es, 9)
	n, err := Sync(context.Background(), rec, sink, []peer.ID{"a"}, SyncOptions{Network: testNetwork, MaxEntries: 4, Rounds: 1})
	require.NoError(t, err)
	require.Equal(t, 12, n)
	require.Equal(t, uint64(21), sink.Tip().Epoch)
	for _, r := range rec.seen {
		require.GreaterOrEqual(t, r.FromEpoch, uint64(10), "nothing below the pin is requested")
	}
	require.False(t, sink.Complete())
}

func TestSyncPersistsProgressAndRestartContinues(t *testing.T) {
	es := chain(t, nodes(t, 4), 20)
	db := memorydb.New()
	sink := pinnedStore(t, db, es, 9)
	// a source that serves two pages and then goes away
	src := direct{"a": newServer(t, store(t, es, 20), Config{})}
	calls := 0
	limited := fetchLimit{inner: src, left: &calls, max: 2}
	n, err := Sync(context.Background(), limited, sink, []peer.ID{"a"}, SyncOptions{Network: testNetwork, MaxEntries: 3, Rounds: 1})
	require.Error(t, err)
	require.Equal(t, 6, n)
	require.Equal(t, uint64(15), sink.Tip().Epoch)
	// restart: the verified progress is durable and the next sync continues from it
	sink = pinnedStore(t, db, es, 9)
	require.Equal(t, uint64(15), sink.Tip().Epoch)
	rec := &recording{inner: src}
	n, err = Sync(context.Background(), rec, sink, []peer.ID{"a"}, SyncOptions{Network: testNetwork, MaxEntries: 3, Rounds: 1})
	require.NoError(t, err)
	require.Equal(t, 6, n)
	require.Equal(t, uint64(16), rec.seen[0].FromEpoch)
	require.Equal(t, uint64(21), sink.Tip().Epoch)
}

type fetchLimit struct {
	inner Fetcher
	left  *int
	max   int
}

func (f fetchLimit) Page(ctx context.Context, id peer.ID, r *Request) (*types.TrustBaseResponse, [][]byte, error) {
	if *f.left >= f.max {
		return nil, nil, context.DeadlineExceeded
	}
	*f.left++
	return f.inner.Page(ctx, id, r)
}

func TestSyncStaleUnavailableDivergentAndWrongNetworkSources(t *testing.T) {
	ns := nodes(t, 4)
	es := chain(t, ns, 20)
	good := newServer(t, store(t, es, 20), Config{})
	run := func(f Fetcher, peers []peer.ID, network types.NetworkID) (*utbstore.Store, int, error) {
		sink := pinnedStore(t, memorydb.New(), es, 9)
		n, err := Sync(context.Background(), f, sink, peers, SyncOptions{Network: network, MaxEntries: 4, Rounds: 1})
		return sink, n, err
	}

	t.Run("stale source: nothing newer than the pin is no progress and no authority", func(t *testing.T) {
		stale := newServer(t, store(t, es, 6), Config{}) // tip 7, below the pin
		s, n, err := run(direct{"s": stale}, []peer.ID{"s"}, testNetwork)
		require.NoError(t, err)
		require.Zero(t, n)
		require.Equal(t, uint64(9), s.Tip().Epoch)
		// a stale source in front of a good one does not end the sync
		s, n, err = run(direct{"s": stale, "g": good}, []peer.ID{"s", "g"}, testNetwork)
		require.NoError(t, err)
		require.Equal(t, 12, n)
		require.Equal(t, uint64(21), s.Tip().Epoch)
	})
	t.Run("unavailable source", func(t *testing.T) {
		s, n, err := run(fetchers{"x": errFetcher{}}, []peer.ID{"x"}, testNetwork)
		require.ErrorIs(t, err, ErrNoPeer)
		require.Zero(t, n)
		require.Equal(t, uint64(9), s.Tip().Epoch)
	})
	t.Run("wrong network", func(t *testing.T) {
		s, n, err := run(direct{"g": good}, []peer.ID{"g"}, testNetwork+1)
		require.ErrorIs(t, err, ErrNoPeer)
		require.Zero(t, n)
		require.Equal(t, uint64(9), s.Tip().Epoch)
	})
	t.Run("divergent branch: valid signatures of the pin's committee, but not the history the pin names", func(t *testing.T) {
		// an alternative history that shares the genesis and diverges at epoch 7: every entry is correctly signed, yet it does not descend from the pin
		fork := forkFrom(t, ns, es, 6, 20) // epochs 7.. differ
		s, n, err := run(direct{"f": newServer(t, store(t, fork, 20), Config{})}, []peer.ID{"f"}, testNetwork)
		require.ErrorIs(t, err, ErrNoPeer)
		require.Zero(t, n)
		require.Equal(t, uint64(9), s.Tip().Epoch)
		// and a good source afterwards completes it
		s, _, err = run(direct{"f": newServer(t, store(t, fork, 20), Config{}), "g": good}, []peer.ID{"f", "g"}, testNetwork)
		require.NoError(t, err)
		require.Equal(t, uint64(21), s.Tip().Epoch)
	})
	t.Run("a source that serves only a forged continuation of the pin", func(t *testing.T) {
		forged := chain(t, ns, 20)
		forged[9].Signatures = nil
		for _, s := range ns[:2] { // below the strict quorum
			require.NoError(t, forged[9].Sign(s.id, s.signer))
		}
		sink := pinnedStore(t, memorydb.New(), es, 9)
		_, err := Sync(context.Background(), fetchers{"bad": &forgedPeer{es: forged, cut: 12}}, sink, []peer.ID{"bad"}, SyncOptions{Network: testNetwork, Rounds: 1, MaxEntries: 4})
		require.ErrorIs(t, err, ErrNoPeer)
		require.ErrorIs(t, err, utbstore.ErrEntry)
		require.Equal(t, uint64(9), sink.Tip().Epoch, "nothing beyond the pin is accepted from the forged branch")
	})
	t.Run("a request below the base is refused by a pinned server", func(t *testing.T) {
		srv := newServer(t, pinnedStore(t, memorydb.New(), es, 9), Config{})
		resp := srv.Respond(&Request{Version: Version, Network: testNetwork, FromEpoch: 2, MaxEntries: 5, MaxBytes: 1 << 16})
		require.Equal(t, types.TrustBaseStatusInvalidRequest, resp.Status)
	})
}

type errFetcher struct{}

func (errFetcher) Page(context.Context, peer.ID, *Request) (*types.TrustBaseResponse, [][]byte, error) {
	return nil, nil, errors.New("down")
}

// forkFrom is a history equal to es up to epoch `common` and an alternative, correctly signed one after it.
func forkFrom(t *testing.T, ns []node, es []*types.RootTrustBaseV2, common, k int) []*types.RootTrustBaseV2 {
	out := append([]*types.RootTrustBaseV2{}, es[:common]...)
	for i := common; i <= k; i++ {
		f := facts(ns, uint64(i+1), uint64(100*i))
		f.StateHash = []byte("alternative-history-state-hash!!")
		e, err := utb.BuildUnsigned(out[i-1], f)
		require.NoError(t, err)
		for _, s := range ns[:3] {
			require.NoError(t, e.Sign(s.id, s.signer))
		}
		out = append(out, e)
	}
	return out
}

func TestExportOfAPinnedStoreIsRefusedUntilItIsComplete(t *testing.T) {
	es := chain(t, nodes(t, 4), 8)
	db := memorydb.New()
	s := pinnedStore(t, db, es, 5)
	_, err := ExportStore(s)
	require.ErrorIs(t, err, ErrIncompleteHistory)
	require.NoError(t, RequireComplete(store(t, es, 8)))
	// backfilled to the genesis entry, the same store exports the complete history, verifiable from the genesis pin
	rs := raw(t, es)
	for e := 4; e >= 1; e-- {
		_, err = s.Backfill(rs[e-1])
		require.NoError(t, err)
	}
	for e := 6; e <= 9; e++ {
		_, err = s.Append(rs[e-1])
		require.NoError(t, err)
	}
	enc, err := ExportStore(s)
	require.NoError(t, err)
	b, err := types.DecodeTrustBaseBundle(enc, types.TrustBaseLimits{MaxBytes: len(enc), MaxEntries: 100})
	require.NoError(t, err)
	require.NoError(t, types.VerifyTrustBaseBundle(b, idOf(t, es[0])))
}
