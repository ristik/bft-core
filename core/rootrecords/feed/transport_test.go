package recordsfeed

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/peerstore"
	"github.com/stretchr/testify/require"
	observation "github.com/unicitynetwork/bft-core/core/epoch/observation"
	p2p "github.com/unicitynetwork/bft-core/core/network"
	"github.com/unicitynetwork/bft-core/core/rootrecords"
	testpeer "github.com/unicitynetwork/bft-core/internal/testutils/peer"
	"github.com/unicitynetwork/bft-go-base/types"
)

type serverFake struct {
	cuts    map[CutKey]Cut
	records []rootrecords.Record
}

func (s serverFake) ControlCut(key CutKey) (Cut, error) {
	if c, ok := s.cuts[key]; ok {
		return c, nil
	}
	return Cut{}, errors.New("pruned")
}

func (s serverFake) Records(from uint64, max int) ([]rootrecords.Record, error) {
	end := min(from+uint64(max), uint64(len(s.records)))
	if from >= end {
		return nil, nil
	}
	return s.records[from:end], nil
}

// The whole route over two real libp2p hosts: a shard pairs with a root, derives the cursor from a cut it verifies against its own
// certificate's tree root, and fetches and verifies the log.
func TestTheShardDerivesTheCursorAndTheLogFromARootOverLibp2p(t *testing.T) {
	root := testpeer.CreatePeer(t, testpeer.CreatePeerConfiguration(t))
	shard := testpeer.CreatePeer(t, testpeer.CreatePeerConfiguration(t))
	stranger := testpeer.CreatePeer(t, testpeer.CreatePeerConfiguration(t))
	for _, p := range []*p2p.Peer{shard, stranger} {
		p.Network().Peerstore().AddAddrs(root.ID(), root.MultiAddresses(), peerstore.PermanentAddrTTL)
	}
	c := buildChain(t, 300)
	cut, origin := c.cutOf(t, 500, 9_000)
	server := NewServer(serverFake{cuts: map[CutKey]Cut{keyOf(t, origin): cut}, records: c.records}, func(id peer.ID) bool { return id == shard.ID() })
	root.RegisterProtocolHandler(ProtocolID, server.Handler)
	t.Cleanup(func() { root.RemoveProtocolHandler(ProtocolID) })

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	src := NewSource(P2PRemote{Opener: FromLibp2p(shard), Roots: []peer.ID{root.ID()}})
	cursor, err := src.Cursor(ctx, origin)
	require.NoError(t, err)
	require.EqualValues(t, 301, cursor.TargetCount)
	require.Equal(t, c.records[300].ID, cursor.TargetTip)
	for _, i := range []uint64{0, 1, 255, 256, 300} {
		r, err := src.Record(i)
		require.NoError(t, err)
		require.Equal(t, c.records[i], r)
	}
	closure, _ := src.Record(0)
	require.EqualValues(t, 1, closure.ClosedEpoch, "the served closed epoch is the one the cut's state authenticates")

	// a round the root no longer holds is unavailable
	late := origin
	late.RootRound = 501
	_, err = NewSource(P2PRemote{Opener: FromLibp2p(shard), Roots: []peer.ID{root.ID()}}).Cursor(ctx, late)
	require.ErrorIs(t, err, ErrUnavailable)

	// a peer outside the allow-list gets nothing
	_, err = NewSource(P2PRemote{Opener: FromLibp2p(stranger), Roots: []peer.ID{root.ID()}}).Cursor(ctx, origin)
	require.ErrorIs(t, err, ErrUnavailable)

	// a root that lies about the cut is caught by the shard's own certificate
	forged := cut
	forgedCtl := *cut.Control
	forgedCtl.Pos = append([]byte(nil), cut.Control.Pos...)
	forgedCtl.Pos[len(forgedCtl.Pos)-1] ^= 1
	forged.Control = &forgedCtl
	liar := testpeer.CreatePeer(t, testpeer.CreatePeerConfiguration(t))
	shard.Network().Peerstore().AddAddrs(liar.ID(), liar.MultiAddresses(), peerstore.PermanentAddrTTL)
	liarServer := NewServer(serverFake{cuts: map[CutKey]Cut{keyOf(t, origin): forged}, records: c.records}, func(peer.ID) bool { return true })
	liar.RegisterProtocolHandler(ProtocolID, liarServer.Handler)
	t.Cleanup(func() { liar.RemoveProtocolHandler(ProtocolID) })
	_, err = NewSource(P2PRemote{Opener: FromLibp2p(shard), Roots: []peer.ID{liar.ID()}}).Cursor(ctx, origin)
	require.ErrorIs(t, err, ErrAuth)
	// the next root in the list is asked when the first has nothing, never trusted when it lies
	good, err := NewSource(
		P2PRemote{Opener: FromLibp2p(shard), Roots: []peer.ID{liar.ID()}},
		P2PRemote{Opener: FromLibp2p(shard), Roots: []peer.ID{root.ID()}},
	).Cursor(ctx, origin)
	require.NoError(t, err, "a lying root is skipped for the honest one")
	require.EqualValues(t, 301, good.TargetCount)
}

type pipeStream struct{ net.Conn }

func (pipeStream) CloseWrite() error { return nil }
func (p pipeStream) Reset() error    { return p.Conn.Close() }

type pipeOpener map[peer.ID]*Server

func (o pipeOpener) CreateStream(_ context.Context, to peer.ID, protocol string) (Stream, error) {
	srv, ok := o[to]
	if !ok || protocol != ProtocolID {
		return nil, errors.New("unreachable")
	}
	c, s := net.Pipe()
	go srv.Serve("shard", pipeStream{s})
	return pipeStream{c}, nil
}

func TestEmptyReplyUsesRequestKind(t *testing.T) {
	r := P2PRemote{Opener: pipeOpener{"a": NewServer(NewSource(), func(peer.ID) bool { return true })}}
	for _, kind := range []uint8{kindCut, kindRecords} {
		raw, err := types.Cbor.Marshal(request{Kind: kind, TreeRoot: make([]byte, 32), Max: 1})
		require.NoError(t, err)
		_, err = r.callOne(t.Context(), "a", raw, kind, MaxCutBytes)
		if kind == kindCut {
			require.ErrorIs(t, err, errNotHeld)
		} else {
			require.Error(t, err)
			require.NotErrorIs(t, err, errNotHeld)
		}
	}
}

func TestTheClientAsksTheNextRootWhenOneHasNothingAndBoundsEveryResponse(t *testing.T) {
	c := buildChain(t, 3)
	cut, origin := c.cutOf(t, 200, 5_000)
	empty := NewServer(serverFake{}, func(peer.ID) bool { return true })
	full := NewServer(serverFake{cuts: map[CutKey]Cut{keyOf(t, origin): cut}, records: c.records}, func(peer.ID) bool { return true })
	src := NewSource(P2PRemote{Opener: pipeOpener{"a": empty, "b": full}, Roots: []peer.ID{"gone", "a", "b"}})
	cursor, err := src.Cursor(context.Background(), origin)
	require.NoError(t, err)
	require.EqualValues(t, 4, cursor.TargetCount)

	// a request is bounded: the server resets an oversized frame instead of reading it
	cl, sv := net.Pipe()
	go empty.Serve("shard", pipeStream{sv})
	big := make([]byte, 4096)
	_ = pipeStream{cl}.SetDeadline(time.Now().Add(time.Second))
	_, _ = cl.Write(append([]byte{0, 0, 16, 0}, big...))
	buf := make([]byte, 4)
	_, err = cl.Read(buf)
	require.Error(t, err, "the server hung up")

	// a malformed request gets no answer
	cl2, sv2 := net.Pipe()
	go full.Serve("shard", pipeStream{sv2})
	_ = cl2.SetDeadline(time.Now().Add(time.Second))
	_ = writeFrame(cl2, []byte{0xff, 0xff})
	_, err = cl2.Read(buf)
	require.Error(t, err)

	// an announcement above the client's bound is refused before it is read
	tooBig, peerEnd := net.Pipe()
	go func() {
		_, _ = peerEnd.Write([]byte{0xff, 0xff, 0xff, 0xff})
		_ = peerEnd.Close()
	}()
	_ = tooBig.SetDeadline(time.Now().Add(time.Second))
	_, err = readFrame(tooBig, MaxCutBytes)
	require.ErrorIs(t, err, ErrWire)
}

func TestTheServersAdmissionGates(t *testing.T) {
	srv := NewServer(serverFake{}, func(id peer.ID) bool { return id != "banned" })
	require.False(t, srv.admit("banned"))
	require.False(t, srv.admit(""))
	for i := 0; i < MaxPendingPerPeer; i++ {
		require.True(t, srv.admit("p"), i)
	}
	require.False(t, srv.admit("p"), "a peer's streams are bounded")
	srv.release("p")
	require.True(t, srv.admit("p"))
	var held []peer.ID
	for i := 0; srv.pending < MaxPendingStreams; i++ {
		id := peer.ID("x" + string(rune(0x61+i)))
		require.True(t, srv.admit(id))
		held = append(held, id)
	}
	require.False(t, srv.admit("overflow"))
	srv.release(held[0])
	require.True(t, srv.admit("overflow"))
}

func TestTheServerNeverReturnsMoreThanABatchWhateverIsAsked(t *testing.T) {
	c := buildChain(t, 400)
	srv := NewServer(serverFake{records: c.records}, func(peer.ID) bool { return true })
	cl, sv := net.Pipe()
	go srv.Serve("shard", pipeStream{sv})
	_ = cl.SetDeadline(time.Now().Add(2 * time.Second))
	raw, err := types.Cbor.Marshal(request{Kind: kindRecords, From: 0, Max: 1 << 30})
	require.NoError(t, err)
	require.NoError(t, writeFrame(cl, raw))
	body, err := readFrame(cl, MaxBatchBytes)
	require.NoError(t, err)
	var wire []wireRecord
	require.NoError(t, types.Cbor.Unmarshal(body, &wire))
	require.Len(t, wire, MaxBatch)
}

func keyOf(t *testing.T, origin observation.RootOriginV2) CutKey {
	t.Helper()
	key, err := KeyOf(origin)
	require.NoError(t, err)
	return key
}

// Rounds overlap across epochs: a root that holds the cut of round 500 in epoch 2 does not answer a request for round 500 in epoch 3,
// nor one for the same round with another tree root, and never substitutes a later cut.
func TestAnotherEpochOrTreeIsNotServedUnderTheSameRound(t *testing.T) {
	c := buildChain(t, 3)
	cut, origin := c.cutOf(t, 500, 9_000)
	held := keyOf(t, origin)
	src := serverFake{cuts: map[CutKey]Cut{held: cut}, records: c.records}
	srv := NewServer(src, func(peer.ID) bool { return true })
	remote := P2PRemote{Opener: pipeOpener{"a": srv}, Roots: []peer.ID{"a"}}

	got, err := remote.Cut(context.Background(), held)
	require.NoError(t, err)
	require.Equal(t, cut.Control.Digest(), got.Control.Digest())

	otherEpoch := held
	otherEpoch.Epoch++
	_, err = remote.Cut(context.Background(), otherEpoch)
	require.ErrorIs(t, err, ErrUnavailable)

	otherTree := held
	otherTree.TreeRoot[0] ^= 1
	_, err = remote.Cut(context.Background(), otherTree)
	require.ErrorIs(t, err, ErrUnavailable)

	later := held
	later.Round++
	_, err = remote.Cut(context.Background(), later)
	require.ErrorIs(t, err, ErrUnavailable, "the latest cut is never substituted")
}

// RecordsFromSource asks exactly one root, so a caller that verifies can move on from a root whose records are wrong; Records keeps asking in order.
func TestRecordsFromSourceAsksOnlyThatRoot(t *testing.T) {
	c := buildChain(t, 3)
	ask := func(srv serverFake) *Server { return NewServer(srv, func(peer.ID) bool { return true }) }
	remote := P2PRemote{
		Opener: pipeOpener{"empty": ask(serverFake{}), "full": ask(serverFake{records: c.records})},
		Roots:  []peer.ID{"gone", "empty", "full"},
	}
	require.Equal(t, 3, remote.Sources())
	ctx := context.Background()
	for i := 0; i < 2; i++ { // unreachable, then a root with no record in the range
		got, err := remote.RecordsFromSource(ctx, i, 0, 10)
		require.Error(t, err, i)
		require.Empty(t, got, i)
	}
	got, err := remote.RecordsFromSource(ctx, 2, 0, 10)
	require.NoError(t, err)
	require.NotEmpty(t, got)
	for _, bad := range []int{-1, 3} {
		_, err = remote.RecordsFromSource(ctx, bad, 0, 10)
		require.ErrorIs(t, err, ErrUnavailable, bad)
	}
	all, err := remote.Records(ctx, 0, 10)
	require.NoError(t, err)
	require.Equal(t, got, all, "Records is the first non-empty answer in order")
}
