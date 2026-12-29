package shardnode

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"log/slog"
	"math"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	libp2pNetwork "github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/peerstore"
	ma "github.com/multiformats/go-multiaddr"
	manet "github.com/multiformats/go-multiaddr/net"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-go-base/types"
	"go.opentelemetry.io/otel/metric"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	"golang.org/x/time/rate"

	"github.com/unicitynetwork/bft-core/core/network"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/observability"
	testobs "github.com/unicitynetwork/bft-core/internal/testutils/observability"
	testpeer "github.com/unicitynetwork/bft-core/internal/testutils/peer"
)

type leaderTestObs struct {
	observability.MeterAndTracer
	log    *slog.Logger
	meters *sdkmetric.MeterProvider // nil: the embedded one
}

func (o leaderTestObs) Meter(name string, options ...metric.MeterOption) metric.Meter {
	if o.meters != nil {
		return o.meters.Meter(name, options...)
	}
	return o.MeterAndTracer.Meter(name, options...)
}

func (o leaderTestObs) Logger() *slog.Logger { return o.log }

// disseminators starts a NetDisseminator on each of n connected hosts. lists gives the peer source of a host; a host it leaves out lists
// all others.
func disseminators(t *testing.T, n int, lists func(hosts []*network.Peer) map[int]PeerLister) ([]*network.Peer, []*NetDisseminator) {
	t.Helper()
	return meteredDisseminators(t, n, nil, lists)
}

func meteredDisseminators(t *testing.T, n int, meters *sdkmetric.MeterProvider, lists func(hosts []*network.Peer) map[int]PeerLister) ([]*network.Peer, []*NetDisseminator) {
	t.Helper()
	factory := testobs.NewFactory(t)
	mt, err := factory.Observability("", "")
	require.NoError(t, err)
	obs := leaderTestObs{MeterAndTracer: mt, log: factory.DefaultLogger(), meters: meters}
	hosts := make([]*network.Peer, n)
	for i := range hosts {
		hosts[i] = testpeer.CreatePeer(t, testpeer.CreatePeerConfiguration(t))
	}
	for _, a := range hosts {
		for _, b := range hosts {
			a.Network().Peerstore().AddAddrs(b.ID(), b.MultiAddresses(), peerstore.PermanentAddrTTL)
		}
	}
	for i, a := range hosts { // connected before the first message: hosts that dial each other at the same time may refuse both dials
		for _, b := range hosts[i+1:] {
			require.Eventually(t, func() bool {
				_, err := a.Network().DialPeer(context.Background(), b.ID())
				return err == nil
			}, 20*time.Second, 50*time.Millisecond)
		}
	}
	sources := lists(hosts)
	ctx, cancel := context.WithCancel(context.Background())
	out := make([]*NetDisseminator, n)
	done := make(chan struct{}, n)
	for i, host := range hosts {
		source := sources[i]
		if source == nil {
			var others StaticPeers
			for j, other := range hosts {
				if j != i {
					others = append(others, other.ID())
				}
			}
			source = others
		}
		d, err := NewNetDisseminatorFrom(host, obs, source)
		require.NoError(t, err)
		out[i] = d
		go func() { _ = d.Run(ctx); done <- struct{}{} }()
	}
	t.Cleanup(func() {
		cancel()
		for range n {
			<-done
		}
	})
	return hosts, out
}

func testBlock(tag byte) Block {
	return Block{Number: 1, Hash: Hash{tag}, StateRoot: Hash{tag}, ParentHash: Hash{tag}, Raw: []byte{tag}}
}

func awaitWithin(d *NetDisseminator, within time.Duration, round uint64, leader peer.ID) (Block, error) {
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	return d.Await(ctx, round, leader.String())
}

func (d *NetDisseminator) keptFor(from peer.ID) (rounds, size int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.kept[from.String()]), keptBytes(d.kept[from.String()])
}

func (d *NetDisseminator) keptTotal() (n int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, rounds := range d.kept {
		n += len(rounds)
	}
	return n
}

// The block of the round's leader is the one used, whether it arrives before or after another validator's block for the round.
func TestAwaitTakesTheLeadersBlock(t *testing.T) {
	const leader, other, follower = 0, 1, 2
	hosts, d := disseminators(t, 3, func([]*network.Peer) map[int]PeerLister { return nil })
	arrived := func(from int, round uint64) func() bool {
		return func() bool {
			d[follower].mu.Lock()
			defer d[follower].mu.Unlock()
			_, ok := d[follower].kept[hosts[from].ID().String()][round]
			return ok
		}
	}
	for round, order := range [][]int{{other, leader}, {leader, other}} {
		round := uint64(round + 1)
		for _, from := range order {
			require.NoError(t, d[from].Publish(context.Background(), round, testBlock(byte(from+1))))
			require.Eventually(t, arrived(from, round), 5*time.Second, 5*time.Millisecond)
		}
		b, err := awaitWithin(d[follower], 5*time.Second, round, hosts[leader].ID())
		require.NoError(t, err)
		require.Equal(t, testBlock(leader+1), b)
	}

	// another validator's block alone ends no wait, and the leader's is taken when it comes
	require.NoError(t, d[other].Publish(context.Background(), 3, testBlock(other+1)))
	require.Eventually(t, arrived(other, 3), 5*time.Second, 5*time.Millisecond)
	_, err := awaitWithin(d[follower], 200*time.Millisecond, 3, hosts[leader].ID())
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.NoError(t, d[leader].Publish(context.Background(), 3, testBlock(leader+1)))
	b, err := awaitWithin(d[follower], 5*time.Second, 3, hosts[leader].ID())
	require.NoError(t, err)
	require.Equal(t, testBlock(leader+1), b)
}

// A host that is not a validator of the shard delivers nothing.
func TestBlocksComeFromValidatorsOnly(t *testing.T) {
	const leader, outsider, follower = 0, 1, 2
	hosts, d := disseminators(t, 3, func(h []*network.Peer) map[int]PeerLister {
		return map[int]PeerLister{follower: StaticPeers{h[leader].ID()}}
	})
	require.NoError(t, d[outsider].Publish(context.Background(), 1, testBlock(9)))
	require.Never(t, func() bool { return d[follower].keptTotal() > 0 }, 500*time.Millisecond, 20*time.Millisecond)
	require.NoError(t, d[leader].Publish(context.Background(), 1, testBlock(1)))
	_, err := awaitWithin(d[follower], 5*time.Second, 1, hosts[leader].ID())
	require.NoError(t, err)
}

// A joiner that leads the first round of its assignment is heard by a validator that still has the assignment before it, once that names
// the joiner as staged; a validator the new assignment leaves out is not heard any more once it is installed.
func TestJoinerLeadsBeforeTheInstall(t *testing.T) {
	const joiner, retired, follower = 0, 1, 2
	var active *ActivePeers
	conf := func(ids ...peer.ID) (out []*types.NodeInfo) {
		for i, id := range ids {
			out = append(out, &types.NodeInfo{NodeID: id.String(), SigKey: bytes.Repeat([]byte{byte(i + 2)}, 33), Stake: 1})
		}
		return out
	}
	hosts, d := disseminators(t, 3, func(h []*network.Peer) map[int]PeerLister {
		var err error
		active, err = NewActivePeers(h[follower].ID(), conf(h[follower].ID(), h[retired].ID()))
		require.NoError(t, err)
		return map[int]PeerLister{follower: active}
	})
	require.NoError(t, active.StageGeneration(1, 1, []string{hosts[follower].ID().String(), hosts[joiner].ID().String()}))
	require.NoError(t, d[joiner].Publish(context.Background(), 7, testBlock(1)))
	require.Eventually(t, func() bool { return d[follower].keptTotal() == 1 }, 5*time.Second, 5*time.Millisecond, "received before the install")
	require.NoError(t, active.Install(1, conf(hosts[follower].ID(), hosts[joiner].ID())))
	b, err := awaitWithin(d[follower], 5*time.Second, 7, hosts[joiner].ID())
	require.NoError(t, err)
	require.Equal(t, testBlock(1), b)

	require.NoError(t, d[retired].Publish(context.Background(), 8, testBlock(2)))
	require.Never(t, func() bool { return d[follower].keptTotal() > 0 }, 500*time.Millisecond, 20*time.Millisecond)
}

func keeping() *NetDisseminator {
	return &NetDisseminator{peers: StaticPeers{}, kept: map[string]map[uint64]Block{}, arrived: make(chan struct{})}
}

// Only rounds from this node's own to a few ahead are kept, the latest block per validator and round, and finished rounds are dropped.
func TestKeptRounds(t *testing.T) {
	const a, b = peer.ID("a"), peer.ID("b")
	send := func(d *NetDisseminator, from peer.ID, round uint64, tag byte) {
		d.deliver(from.String(), &disseminatedBlock{Round: round, Raw: []byte{tag}})
	}
	d := keeping()
	require.NoError(t, d.Publish(context.Background(), 100, Block{}))
	for _, round := range []uint64{1, 99, 100 + shardPayloadRoundsAhead + 1, math.MaxUint64} {
		send(d, a, round, 1)
	}
	require.Zero(t, d.keptTotal())

	// a leader ahead of this node, and a second block of a round
	send(d, a, 100+shardPayloadRoundsAhead, 1)
	send(d, a, 102, 1)
	send(d, a, 102, 2)
	send(d, b, 102, 3)
	require.Equal(t, 3, d.keptTotal())
	got, err := awaitWithin(d, time.Second, 102, a)
	require.NoError(t, err)
	require.Equal(t, []byte{2}, got.Raw)

	// the leader starts the round again
	send(d, a, 102, 4)
	got, err = awaitWithin(d, time.Second, 102, a)
	require.NoError(t, err)
	require.Equal(t, []byte{4}, got.Raw)

	// the round of the block that nobody took is finished
	_, err = awaitWithin(d, time.Millisecond, 103, a)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	n, _ := d.keptFor(b)
	require.Zero(t, n)
	require.Equal(t, 1, d.keptTotal())
}

// What is kept stays bounded over many rounds, whether this node takes part in them or not, and one validator's blocks never cost
// another's.
func TestKeptBlocksStayBounded(t *testing.T) {
	const a, b, c = peer.ID("a"), peer.ID("b"), peer.ID("c")
	d := keeping()
	d.deliver(b.String(), &disseminatedBlock{Round: 5, Raw: []byte{5}})
	for round := uint64(1); round <= 5000; round++ { // no round of its own yet
		d.deliver(a.String(), &disseminatedBlock{Round: round, Raw: []byte{1}})
	}
	n, _ := d.keptFor(a)
	require.Equal(t, shardPayloadRoundsAhead, n)
	_, err := awaitWithin(d, time.Second, 5, b)
	require.NoError(t, err)

	d = keeping()
	d.deliver(b.String(), &disseminatedBlock{Round: 5, Raw: []byte{5}})
	large := make([]byte, 6<<20)
	for round := uint64(1); round <= 10; round++ {
		d.deliver(a.String(), &disseminatedBlock{Round: round, Raw: large})
	}
	_, size := d.keptFor(a)
	require.LessOrEqual(t, size, shardPayloadPerPeer)
	_, err = awaitWithin(d, time.Second, 10, a)
	require.NoError(t, err, "the latest ones are kept")

	d = keeping()
	for round := uint64(1); round <= 5000; round++ {
		for _, from := range []peer.ID{a, b, c} {
			d.deliver(from.String(), &disseminatedBlock{Round: round, Raw: []byte{1}})
		}
		_, err := awaitWithin(d, time.Second, round, a)
		require.NoError(t, err)
		require.LessOrEqual(t, d.keptTotal(), 2)
	}

	loop := NewLoopbackDisseminator()
	for round := uint64(1); round <= 5000; round++ {
		require.NoError(t, loop.Publish(context.Background(), round, Block{}))
	}
	require.LessOrEqual(t, len(loop.waiter), loopbackRounds+1)
}

// A closed disseminator returns an error, not an empty block, also to a wait that is open.
func TestAwaitAfterClose(t *testing.T) {
	for _, d := range []interface {
		Disseminator
		Close()
	}{keeping(), NewLoopbackDisseminator()} {
		got := make(chan error, 1)
		go func() { _, err := d.Await(context.Background(), 1, "a"); got <- err }()
		time.Sleep(20 * time.Millisecond)
		d.Close()
		require.ErrorIs(t, <-got, ErrDisseminationClosed)
		_, err := d.Await(context.Background(), 1, "a")
		require.ErrorIs(t, err, ErrDisseminationClosed)
	}
}

// leavingPeers lists one validator, which leaves the set after it was asked about left times.
type leavingPeers struct {
	StaticPeers
	left atomic.Int64
}

func (p *leavingPeers) Allowed(peer.ID) bool { return p.left.Add(-1) >= 0 }

// A validator that leaves the set while its message is being read is not heard.
func TestSenderIsCheckedAfterReading(t *testing.T) {
	const leader, follower = 0, 1
	var source leavingPeers
	hosts, d := disseminators(t, 2, func([]*network.Peer) map[int]PeerLister { return map[int]PeerLister{follower: &source} })
	source.left.Store(1)
	require.NoError(t, d[leader].Publish(context.Background(), 1, testBlock(1)))
	require.Eventually(t, func() bool { return source.left.Load() < 0 }, 5*time.Second, 5*time.Millisecond, "asked again after reading")
	require.Never(t, func() bool { return d[follower].keptTotal() > 0 }, 300*time.Millisecond, 20*time.Millisecond)
	source.left.Store(math.MaxInt64)
	require.NoError(t, d[leader].Publish(context.Background(), 1, testBlock(1)))
	_, err := awaitWithin(d[follower], 5*time.Second, 1, hosts[leader].ID())
	require.NoError(t, err)
}

// What one validator has in transit is limited, and does not cost another one's block.
func TestBlocksInTransitAreLimited(t *testing.T) {
	const slow, leader, follower = 0, 1, 2
	hosts, d := disseminators(t, 3, func([]*network.Peer) map[int]PeerLister { return nil })
	for range 2 { // announced and never sent
		s, err := hosts[slow].CreateStream(t.Context(), hosts[follower].ID(), ProtocolShardPayload)
		require.NoError(t, err)
		t.Cleanup(func() { _ = s.Reset() })
		_, err = s.Write(binary.AppendUvarint(nil, maxShardPayloadFrame))
		require.NoError(t, err)
	}
	time.Sleep(200 * time.Millisecond) // both are being read
	require.NoError(t, d[slow].Publish(context.Background(), 1, testBlock(1)))
	require.NoError(t, d[leader].Publish(context.Background(), 1, testBlock(2)))
	_, err := awaitWithin(d[follower], 5*time.Second, 1, hosts[leader].ID())
	require.NoError(t, err)
	_, err = awaitWithin(d[follower], 300*time.Millisecond, 1, hosts[slow].ID())
	require.ErrorIs(t, err, context.DeadlineExceeded)
}

// A message over the frame limit is refused before it is read, a body over the block limit after it; the largest block fits. Both refusals are counted.
func TestBlockFrameLimit(t *testing.T) {
	const leader, follower = 0, 1
	reader := sdkmetric.NewManualReader()
	refused := func() (n int64) {
		var all metricdata.ResourceMetrics
		require.NoError(t, reader.Collect(t.Context(), &all))
		for _, scope := range all.ScopeMetrics {
			for _, m := range scope.Metrics {
				if sum, ok := m.Data.(metricdata.Sum[int64]); ok && m.Name == "p2p.refused_frames" {
					for _, p := range sum.DataPoints {
						n += p.Value
					}
				}
			}
		}
		return n
	}
	hosts, d := meteredDisseminators(t, 2, sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)), func([]*network.Peer) map[int]PeerLister { return nil })
	block := testBlock(1)
	block.Raw = make([]byte, maxShardPayloadFrame)
	require.ErrorIs(t, d[leader].Publish(context.Background(), 1, block), network.ErrFrameTooLarge)
	// Bypass the sender's check to exercise the receiver independently.
	stream, err := hosts[leader].CreateStream(t.Context(), hosts[follower].ID(), ProtocolShardPayload)
	require.NoError(t, err)
	defer stream.Reset()
	_, err = stream.Write(binary.AppendUvarint(nil, maxShardPayloadFrame+1))
	require.NoError(t, err)
	_, err = awaitWithin(d[follower], time.Second, 1, hosts[leader].ID())
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.EqualValues(t, 1, refused())

	block.Raw = make([]byte, MaxBlockBytes+1)
	require.NoError(t, d[leader].Publish(context.Background(), 1, block))
	_, err = awaitWithin(d[follower], time.Second, 1, hosts[leader].ID())
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.EqualValues(t, 2, refused())

	block.Raw = make([]byte, MaxBlockBytes)
	require.NoError(t, d[leader].Publish(context.Background(), 1, block))
	b, err := awaitWithin(d[follower], 5*time.Second, 1, hosts[leader].ID())
	require.NoError(t, err)
	require.Len(t, b.Raw, MaxBlockBytes)
}

func TestShardPayloadPauseWithinWriteDeadline(t *testing.T) {
	hosts, d := disseminators(t, 2, func([]*network.Peer) map[int]PeerLister { return nil })
	raw := make([]byte, 636_000)
	payload, err := types.Cbor.Marshal(&disseminatedBlock{Round: 1, Raw: raw})
	require.NoError(t, err)
	stream, err := hosts[0].CreateStream(t.Context(), hosts[1].ID(), ProtocolShardPayload)
	require.NoError(t, err)
	defer stream.Reset()

	// The first wait ends while the block is in flight. A repeat of the
	// same round can take it even after the old size-based limit (2.61 s).
	_, err = stream.Write(binary.AppendUvarint(nil, uint64(len(payload))))
	require.NoError(t, err)
	_, err = awaitWithin(d[1], 100*time.Millisecond, 1, hosts[0].ID())
	require.ErrorIs(t, err, context.DeadlineExceeded)
	time.Sleep(3 * time.Second)
	_, err = stream.Write(payload)
	require.NoError(t, err)
	require.NoError(t, stream.CloseWrite())
	got, err := awaitWithin(d[1], time.Second, 1, hosts[0].ID())
	require.NoError(t, err)
	require.True(t, bytes.Equal(got.Raw, raw))
}

func TestShardPayloadFollowsTimingRecord(t *testing.T) {
	hosts, d := disseminators(t, 2, func([]*network.Peer) map[int]PeerLister { return nil })
	chain := &recordChain{pace: map[uint64]certification.Pace{
		0: paceOf(t, 800, 500, 4_000, 16_000),
		1: paceOf(t, 800, 500, 1_000, 5_000),
	}}
	n := newRecordNode(t, "follower", newSeqExecutor(), d[1], chain.read)
	require.Equal(t, 4*time.Second, d[1].followerWait())
	require.NoError(t, n.round.followPace(t.Context(), BlockRef{Hash: Hash{1}}))
	require.Equal(t, DefaultAwaitTimeout, d[1].followerWait())
	require.NoError(t, n.round.followPace(t.Context(), BlockRef{Number: 1, Hash: Hash{2}}))
	require.Equal(t, 2500*time.Millisecond, d[1].followerWait())

	stream, err := hosts[0].CreateStream(t.Context(), hosts[1].ID(), ProtocolShardPayload)
	require.NoError(t, err)
	defer stream.Reset()
	_, err = stream.Write(binary.AppendUvarint(nil, 2_000_000))
	require.NoError(t, err)
	require.NoError(t, stream.SetReadDeadline(time.Now().Add(3750*time.Millisecond)))
	_, err = stream.Read(make([]byte, 1))
	require.ErrorIs(t, err, libp2pNetwork.ErrReset)
}

func TestShardPayloadOnSlowLink(t *testing.T) {
	leader := testpeer.CreatePeer(t, testpeer.CreatePeerConfiguration(t))
	follower := testpeer.CreatePeer(t, testpeer.CreatePeerConfiguration(t))
	_, target, err := manet.DialArgs(follower.MultiAddresses()[0])
	require.NoError(t, err)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr, err := ma.NewMultiaddr("/ip4/127.0.0.1/tcp/" + strconv.Itoa(listener.Addr().(*net.TCPAddr).Port))
	require.NoError(t, err)
	leader.Network().Peerstore().AddAddr(follower.ID(), addr, peerstore.PermanentAddrTTL)

	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	var group sync.WaitGroup
	defer func() {
		cancel()
		_ = listener.Close()
		group.Wait()
	}()
	group.Go(func() {
		src, err := listener.Accept()
		if err != nil {
			return
		}
		defer src.Close()
		dst, err := net.DialTimeout("tcp", target, time.Second)
		if err != nil {
			return
		}
		defer dst.Close()
		stop := context.AfterFunc(ctx, func() {
			_ = src.Close()
			_ = dst.Close()
		})
		defer stop()
		group.Go(func() { _, _ = io.Copy(src, dst) })
		// Shape the TCP link below libp2p, including its flow control.
		buf := make([]byte, 32<<10)
		limit := rate.NewLimiter(3<<20, len(buf))
		for {
			n, err := src.Read(buf)
			if n == 0 || limit.WaitN(ctx, n) != nil {
				return
			}
			if _, writeErr := dst.Write(buf[:n]); writeErr != nil || err != nil {
				return
			}
		}
	})

	factory := testobs.NewFactory(t)
	mt, err := factory.Observability("", "")
	require.NoError(t, err)
	obs := leaderTestObs{MeterAndTracer: mt, log: factory.DefaultLogger()}
	out, err := NewNetDisseminator(leader, obs, []peer.ID{follower.ID()})
	require.NoError(t, err)
	in, err := NewNetDisseminator(follower, obs, []peer.ID{leader.ID()})
	require.NoError(t, err)
	group.Go(func() { _ = out.Run(ctx) })
	group.Go(func() { _ = in.Run(ctx) })
	require.NoError(t, leader.DialDirect(ctx, follower.ID()))

	block := testBlock(1)
	block.Raw = bytes.Repeat([]byte{1}, MaxBlockBytes)
	block.BlockSize = MaxBlockBytes
	wait, stop := context.WithTimeout(ctx, DefaultAwaitTimeout)
	defer stop()
	require.NoError(t, out.Publish(wait, 1, block))
	got, err := in.Await(wait, 1, leader.ID().String())
	require.NoError(t, err)
	require.True(t, bytes.Equal(got.Raw, block.Raw))
}

func TestShardPayloadRetriesFailedWrite(t *testing.T) {
	hosts, d := disseminators(t, 2, func([]*network.Peer) map[int]PeerLister { return nil })
	var attempts atomic.Int32
	d[0].net.SetSendFault(func(_ string, _ peer.ID, attempt int) (bool, error) {
		attempts.Add(1)
		if attempt == 1 {
			return false, network.ErrNotDelivered
		}
		return true, nil
	})
	block := testBlock(1)
	require.NoError(t, d[0].Publish(t.Context(), 1, block))
	got, err := awaitWithin(d[1], DefaultAwaitTimeout, 1, hosts[0].ID())
	require.NoError(t, err)
	require.Equal(t, block, got)
	require.EqualValues(t, 2, attempts.Load())
}
