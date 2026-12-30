package archivewiring

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"sync/atomic"
	"testing"
	"time"

	gethtypes "github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/rlp"
	libp2pnetwork "github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/peerstore"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/archive"
	"github.com/unicitynetwork/bft-core/core/network"
	"github.com/unicitynetwork/bft-core/core/shardnode"
	testpeer "github.com/unicitynetwork/bft-core/internal/testutils/peer"
	"github.com/unicitynetwork/bft-go-base/types"
)

func TestRecoverySourceReadsAndVerifiesCertifiedArchiveSuffix(t *testing.T) {
	t.Parallel()
	f := newWiringFixture(t, 1)
	q, rec := f.record(t, 0)
	first := f.entries[0].Candidate
	genesis := shardnode.BlockRef{Number: first.ParentNumber, Hash: first.ParentHash, StateRoot: first.ParentState}
	target := q.BlockHash[:]

	t.Run("archive entry accepted", func(t *testing.T) {
		local, err := archive.Open(t.TempDir())
		require.NoError(t, err)
		require.NoError(t, local.Put(q, rec))
		source := &RecoverySource{Context: f.context, Subject: f.subject, Local: local, Limits: DefaultLimits(), MaxBlocks: 8}
		entries, err := source.FetchSuffix(context.Background(), genesis, target)
		require.NoError(t, err)
		require.Len(t, entries, 1)
		require.True(t, bytes.Equal(q.BlockHash[:], entries[0].Block.Hash))
		require.True(t, bytes.Equal(recHeaderRoot(t, rec), entries[0].Block.StateRoot))
	})

	t.Run("tampered certificate refused", func(t *testing.T) {
		local, err := archive.Open(t.TempDir())
		require.NoError(t, err)
		altered := *rec

		var result types.UnicityCertificate
		require.NoError(t, types.Cbor.Unmarshal(rec.ResultingUC, &result))
		result.InputRecord.Hash[0] ^= 0xff
		altered.ResultingUC, err = types.Cbor.Marshal(&result)
		require.NoError(t, err)
		require.NoError(t, local.Put(q, &altered))
		source := &RecoverySource{Context: f.context, Subject: f.subject, Local: local, Limits: DefaultLimits(), MaxBlocks: 8}
		_, err = source.FetchSuffix(context.Background(), genesis, target)
		require.ErrorIs(t, err, ErrArchiveRecoveryUnavailable)
		require.False(t, errors.Is(err, ErrArchiveRecoveryInvalid))
	})

	t.Run("missing record is retryable unavailable", func(t *testing.T) {
		local, err := archive.Open(t.TempDir())
		require.NoError(t, err)
		source := &RecoverySource{Context: f.context, Subject: f.subject, Local: local, Limits: DefaultLimits(), MaxBlocks: 8}
		_, err = source.FetchSuffix(context.Background(), genesis, target)
		require.ErrorIs(t, err, ErrArchiveRecoveryUnavailable)
		// The source reports availability only; it never mutates journal state.
		require.False(t, errors.Is(err, ErrArchiveRecoveryInvalid))
	})
}

func TestRecoverySourceSkipsCorruptFirstReplica(t *testing.T) {
	t.Parallel()
	f := newWiringFixture(t, 1)
	q, rec := f.record(t, 0)
	first := f.entries[0].Candidate
	genesis := shardnode.BlockRef{Number: first.ParentNumber, Hash: first.ParentHash, StateRoot: first.ParentState}
	sender := testpeer.CreatePeer(t, testpeer.CreatePeerConfiguration(t))
	badReplica := testpeer.CreatePeer(t, testpeer.CreatePeerConfiguration(t))
	goodReplica := testpeer.CreatePeer(t, testpeer.CreatePeerConfiguration(t))
	sender.Network().Peerstore().AddAddrs(badReplica.ID(), badReplica.MultiAddresses(), peerstore.PermanentAddrTTL)
	sender.Network().Peerstore().AddAddrs(goodReplica.ID(), goodReplica.MultiAddresses(), peerstore.PermanentAddrTTL)
	badStore, err := archive.Open(t.TempDir())
	require.NoError(t, err)
	corrupt := *rec
	corrupt.Body = []byte{0xc1, 0x80}
	require.NoError(t, badStore.Put(q, &corrupt))
	goodStore, err := archive.Open(t.TempDir())
	require.NoError(t, err)
	require.NoError(t, goodStore.Put(q, rec))
	for _, endpoint := range []struct {
		host  shardnode.EvidenceHost
		store *archive.Store
	}{{badReplica, badStore}, {goodReplica, goodStore}} {
		server, serverErr := NewServer(endpoint.store, q.Context, func(context.Context, archive.Request, *archive.Record) error { return nil }, []peer.ID{sender.ID()}, DefaultLimits())
		require.NoError(t, serverErr)
		server.Register(context.Background(), endpoint.host)
	}
	local, err := archive.Open(t.TempDir())
	require.NoError(t, err)
	source := &RecoverySource{Context: f.context, Subject: f.subject, Local: local, Host: sender,
		Replicas: []peer.ID{badReplica.ID(), goodReplica.ID()}, Limits: DefaultLimits(), MaxBlocks: 8}
	var logs bytes.Buffer
	source.Log = slog.New(slog.NewTextHandler(&logs, nil))
	entries, err := source.FetchSuffix(context.Background(), genesis, q.BlockHash[:])
	require.NoError(t, err)
	require.Len(t, entries, 1)
	require.True(t, bytes.Equal(q.BlockHash[:], entries[0].Block.Hash))
	require.Contains(t, logs.String(), "level=WARN")
	require.Contains(t, logs.String(), "invalid block body")
}

func TestRecoveryDistinguishesUnavailableFromWrongRequest(t *testing.T) {
	p := newPlanFixture(t, 1)
	q, _ := p.f.record(t, 0)
	source := p.source
	var logs bytes.Buffer
	source.Log = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	_, err := Fetch(t.Context(), source.Host, source.Replicas[0], q, source.Limits)
	require.ErrorIs(t, err, archive.ErrUnavailable)
	_, err = source.fetchVerifiedChain(t.Context(), q, [32]byte(p.genesis.Hash), 2)
	require.ErrorIs(t, err, archive.ErrUnavailable)
	require.Contains(t, logs.String(), "level=DEBUG")
	require.Contains(t, logs.String(), source.Replicas[0].String())
	require.NotContains(t, logs.String(), "level=WARN")

	other := q
	other.BlockHash[0] ^= 1
	wire, err := archive.EncodeResponse(archive.Response{Request: other, Outcome: archive.Unavailable})
	require.NoError(t, err)
	_, err = decodeRecord(q, wire)
	require.ErrorIs(t, err, ErrReplica)
	require.NotErrorIs(t, err, archive.ErrUnavailable)
	require.NotErrorIs(t, err, archive.ErrInvalid)
	require.ErrorContains(t, err, "response block")
}

func TestRecoveryLogsMismatchAfterUsableChainPrefix(t *testing.T) {
	p := newPlanFixture(t, 2)
	q, rec := p.f.record(t, 1)
	wire, err := archive.EncodeResponse(archive.Response{Request: q, Outcome: archive.OK, Record: rec})
	require.NoError(t, err)
	// Repeat the head where the parent belongs.
	reply := chainAnswer([][]byte{wire, wire})
	remote := testpeer.CreatePeer(t, testpeer.CreatePeerConfiguration(t))
	sender := p.source.Host.(*network.Peer)
	sender.Network().Peerstore().AddAddrs(remote.ID(), remote.MultiAddresses(), peerstore.PermanentAddrTTL)
	remote.RegisterProtocolHandler(ProtocolArchive, func(stream libp2pnetwork.Stream) {
		defer stream.Close()
		if _, err := readFrame(stream, maxArchiveFrameBytes); err == nil {
			_ = writeFrame(stream, reply)
		}
	})
	p.source.Replicas = []peer.ID{remote.ID()}
	var logs bytes.Buffer
	p.source.Log = slog.New(slog.NewTextHandler(&logs, nil))
	chain, err := p.source.fetchVerifiedChain(t.Context(), q, [32]byte(p.genesis.Hash), 2)
	require.NoError(t, err)
	require.Len(t, chain, 1)
	require.Contains(t, logs.String(), "level=WARN")
	require.Contains(t, logs.String(), "response block")
}

func TestRecoveryRetriesLatePublication(t *testing.T) {
	p := newPlanFixture(t, 1)
	q, rec := p.f.record(t, 0)
	host := &sourceHost{EvidenceHost: p.source.Host}
	p.source.Host = host
	host.route = func(_ context.Context, _ peer.ID, attempt int64) (libp2pnetwork.Stream, error, bool) {
		if attempt == 3 {
			require.NoError(t, p.replica.Put(q, rec))
		}
		return nil, nil, false
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	entries, err := p.source.FetchSuffix(ctx, p.genesis, q.BlockHash[:])
	require.NoError(t, err)
	require.Len(t, entries, 1)
	require.EqualValues(t, 3, host.total())
}

func TestRecoveryBacksOffRefusedSourceAndContinuesWithNext(t *testing.T) {
	p := newPlanFixture(t, 3)
	p.serve(t, 1, 3)
	source := p.source
	refusing := testpeer.CreatePeer(t, testpeer.CreatePeerConfiguration(t))
	sender := source.Host.(*network.Peer)
	sender.Network().Peerstore().AddAddrs(refusing.ID(), refusing.MultiAddresses(), peerstore.PermanentAddrTTL)
	server, err := NewServer(p.second, p.f.subject, func(context.Context, archive.Request, *archive.Record) error { return nil }, []peer.ID{refusing.ID()}, DefaultLimits())
	require.NoError(t, err)
	server.Register(context.Background(), refusing)
	source.Replicas = append([]peer.ID{refusing.ID()}, source.Replicas...)
	var exchanges atomic.Int64
	source.Host = latencyHost{EvidenceHost: sender, exchanges: &exchanges}
	q, _ := p.f.record(t, 2)
	chain, err := source.fetchVerifiedChain(context.Background(), q, [32]byte(p.genesis.Hash), 3)
	require.NoError(t, err)
	require.Len(t, chain, 3)
	require.EqualValues(t, 2, exchanges.Load(), "one chain request per source")
	_, _, _, err = source.fetchVerifiedRecord(context.Background(), q)
	require.NoError(t, err)
	require.EqualValues(t, 3, exchanges.Load(), "only the serving replica was asked again")
}

func TestRecoveryReusesAdmittedSourceWithinTenSeconds(t *testing.T) {
	t.Parallel()
	p := newPlanFixture(t, 1)
	p.serve(t, 1, 1)
	source := p.source
	sender := source.Host.(*network.Peer)
	remote := testpeer.CreatePeer(t, testpeer.CreatePeerConfiguration(t))
	id := remote.ID()
	sender.Network().Peerstore().AddAddrs(id, remote.MultiAddresses(), peerstore.PermanentAddrTTL)
	server, err := NewServer(p.second, p.f.subject, func(context.Context, archive.Request, *archive.Record) error { return nil }, []peer.ID{sender.ID()}, DefaultLimits())
	require.NoError(t, err)
	var admitted atomic.Bool
	server.SetPeerAuthorizer(func(peer.ID) bool { return admitted.Load() })
	server.Register(context.Background(), remote)
	source.Replicas = []peer.ID{id}
	q, _ := p.f.record(t, 0)
	ctx := context.Background()

	// Start at the fourth expired refusal so the next request reaches the cap.
	for range 4 {
		source.refusals.observe(id, time.Now().Add(-time.Minute), ErrPeerNotAllowed)
	}
	_, _, _, err = source.fetchVerifiedRecord(ctx, q)
	require.ErrorIs(t, err, ErrPeerNotAllowed)
	admitted.Store(true)
	wait := time.Until(source.refusals.peers[id].until)
	require.Positive(t, wait)
	require.LessOrEqual(t, wait, 10*time.Second)
	time.Sleep(wait)
	_, rec, _, err := source.fetchVerifiedRecord(ctx, q)
	require.NoError(t, err)
	require.NotNil(t, rec)
	require.NotContains(t, source.refusals.peers, id)

	admitted.Store(false)
	_, _, _, err = source.fetchVerifiedRecord(ctx, q)
	require.ErrorIs(t, err, ErrPeerNotAllowed)
	require.Equal(t, time.Second, source.refusals.peers[id].delay)
}

func TestRecoveryRefusalDelayDoublesAndClears(t *testing.T) {
	var refusals recoveryRefusals
	now := time.Now()
	for _, delay := range []time.Duration{1, 2, 4, 8, 10, 10} {
		refusals.observe("first", now, ErrPeerNotAllowed)
		require.False(t, refusals.waiting("second", now))
		now = now.Add(delay * time.Second)
		require.True(t, refusals.waiting("first", now.Add(-time.Nanosecond)))
		require.False(t, refusals.waiting("first", now))
	}
	refusals.observe("first", now, nil)
	refusals.observe("first", now, ErrPeerNotAllowed)
	require.False(t, refusals.waiting("first", now.Add(time.Second)))
}

func recHeaderRoot(t *testing.T, rec *archive.Record) []byte {
	t.Helper()
	var h gethtypes.Header
	if err := rlp.DecodeBytes(rec.Header, &h); err != nil {
		t.Fatal(err)
	}
	return h.Root.Bytes()
}
