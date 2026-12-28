package network

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"reflect"
	"sync"
	"testing"
	"time"

	libp2pNetwork "github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/peerstore"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-go-base/types"

	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/internal/testutils/observability"
)

const productionSendTimeout = 300 * time.Millisecond

func requestWithProof(size int) *certification.BlockCertificationRequest {
	return &certification.BlockCertificationRequest{PartitionID: 1, NodeID: "n", InputRecord: &types.InputRecord{Version: 1}, ZkProof: make([]byte, size)}
}

// sendTimes records the time each attempt gets. A stuck attempt ends with its deadline, as a write to a peer that reads nothing does.
type sendTimes struct {
	mu    sync.Mutex
	times []time.Duration
}

func recordSendTimes(n *LibP2PNetwork, stuck bool) *sendTimes {
	r := &sendTimes{}
	n.connected = func(peer.ID) bool { return true }
	n.sendData = func(ctx context.Context, _ *Peer, _ string, _ []byte, _ peer.ID) error {
		deadline, _ := ctx.Deadline()
		r.mu.Lock()
		r.times = append(r.times, time.Until(deadline))
		r.mu.Unlock()
		if stuck {
			<-ctx.Done()
			return notDelivered{ctx.Err()}
		}
		return nil
	}
	return r
}

func (r *sendTimes) all() []time.Duration {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]time.Duration(nil), r.times...)
}

func TestSendTimeFollowsTheSize(t *testing.T) {
	obs := observability.NOPObservability()
	roots, err := NewLibP2RootConsensusNetwork(createPeer(t), 8, productionSendTimeout, obs)
	require.NoError(t, err)
	shard, err := NewShardNetwork(createPeer(t), obs, DefaultShardNetworkOptions)
	require.NoError(t, err)
	forward := func(size int) any {
		return &abdrc.IrChangeReqMsg{Author: "a", IrChangeReq: &drctypes.IRChangeReq{Partition: 1, Requests: []*certification.BlockCertificationRequest{requestWithProof(size)}}}
	}
	for _, tc := range []struct {
		name     string
		n        *LibP2PNetwork
		msg      any
		min, max time.Duration
	}{
		{"small proposal", roots, proposalOfSize(t, 4096), 300 * time.Millisecond, 350 * time.Millisecond},
		{"proposal of 125 KB", roots, proposalOfSize(t, 125_000), 1200 * time.Millisecond, 1300 * time.Millisecond},
		{"proposal of 2 MB", roots, proposalOfSize(t, 2_000_000), 2900 * time.Millisecond, defaultRoundTimeout},
		{"small forward", roots, forward(2048), 300 * time.Millisecond, 350 * time.Millisecond},
		{"forward of 2 MB", roots, forward(2_000_000), 2900 * time.Millisecond, defaultRoundTimeout},
		{"small request", shard.LibP2PNetwork, requestWithProof(2048), 300 * time.Millisecond, 350 * time.Millisecond},
		{"request of 2 MB", shard.LibP2PNetwork, requestWithProof(2_000_000), 2900 * time.Millisecond, defaultRoundTimeout},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := recordSendTimes(tc.n, false)
			require.NoError(t, tc.n.Send(t.Context(), tc.msg, "receiver"))
			require.Eventually(t, func() bool { return len(got.all()) == 1 }, 10*time.Second, time.Millisecond)
			// The clock starts before the attempt is recorded, so a loaded host can only shorten what is seen.
			require.LessOrEqual(t, got.all()[0], tc.max)
			require.Greater(t, got.all()[0], tc.min-100*time.Millisecond)
		})
	}
}

// After repeated timeouts the rounds get longer, and with them the time a large proposal may take.
func TestSendTimeFollowsTheRoundTimeout(t *testing.T) {
	n, err := NewLibP2RootConsensusNetwork(createPeer(t), 8, productionSendTimeout, observability.NOPObservability())
	require.NoError(t, err)
	gate := &testGate{timeout: 9 * time.Second}
	n.SetRootConsensusGate(gate)
	got := recordSendTimes(n, false)
	require.NoError(t, n.Send(t.Context(), proposalOfSize(t, 2_000_000), "receiver"))
	require.Eventually(t, func() bool { return len(got.all()) == 1 }, 10*time.Second, time.Millisecond)
	require.InDelta(t, 9*time.Second, got.all()[0], float64(300*time.Millisecond))
}

// All attempts to a receiver that takes nothing end with the round's timeout, whatever the size.
func TestSendEndsWithTheRoundTimeout(t *testing.T) {
	roundTimeout := drctypes.DefaultRoundTimeoutMillis * time.Millisecond
	for name, size := range map[string]int{"small": 4096, "125 KB": 125_000, "2 MB": 2_000_000} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			n, err := NewLibP2RootConsensusNetwork(createPeer(t), 8, productionSendTimeout, observability.NOPObservability())
			require.NoError(t, err)
			got := recordSendTimes(n, true)
			data, err := serializeMsg(proposalOfSize(t, size))
			require.NoError(t, err)
			start := time.Now()
			_, err = n.sendWithRetries(t.Context(), n.self, n.sendProtocols[reflect.TypeOf(&abdrc.ProposalMsg{})], data, "receiver")
			require.ErrorIs(t, err, ErrNotDelivered)
			require.Less(t, time.Since(start), roundTimeout+500*time.Millisecond)
			if size == 4096 {
				require.Len(t, got.all(), 1+consensusSendRetries, "a small message keeps its repeats")
			}
		})
	}
}

// One receiver that opens the stream and reads nothing does not hold up the others, and its sends end instead of adding up.
func TestSlowReceiverDoesNotDelayTheOthers(t *testing.T) {
	sender, slow := createPeer(t), createPeer(t)
	out, err := NewLibP2RootConsensusNetwork(sender, 8, productionSendTimeout, observability.NOPObservability())
	require.NoError(t, err)
	gate := &testGate{known: map[peer.ID]bool{sender.ID(): true}, current: map[peer.ID]bool{sender.ID(): true}, eligible: map[peer.ID]bool{sender.ID(): true}}
	connect := func(p *Peer) {
		sender.Network().Peerstore().AddAddrs(p.ID(), p.MultiAddresses(), peerstore.PermanentAddrTTL)
		require.NoError(t, sender.host.Connect(t.Context(), peer.AddrInfo{ID: p.ID(), Addrs: p.MultiAddresses()}))
	}
	release := make(chan struct{})
	defer close(release)
	slow.host.SetStreamHandler(protocol.ID(ProtocolRootProposal), func(s libp2pNetwork.Stream) { <-release; _ = s.Reset() })
	connect(slow)
	receivers := []peer.ID{slow.ID()}
	var in []<-chan any
	for range 2 {
		p := createPeer(t)
		n, err := NewLibP2RootConsensusNetwork(p, 8, productionSendTimeout, observability.NOPObservability())
		require.NoError(t, err)
		t.Cleanup(n.Close)
		n.SetRootConsensusGate(gate)
		connect(p)
		in = append(in, n.ReceivedChannel())
		receivers = append(receivers, p.ID())
	}
	watch := &countedSends{}
	for round := uint64(1); round <= 3; round++ {
		msg := proposalOfSize(t, 2_000_000)
		msg.Block.Round = round
		require.NoError(t, out.Send(WithSendWatch(t.Context(), watch), msg, receivers...))
		for _, ch := range in {
			expectProposal(t, ch, round)
		}
		require.Positive(t, watch.running(), "the others have it while the slow receiver's send is still under way")
	}
	require.Eventually(t, func() bool { return watch.running() == 0 }, 10*time.Second, 10*time.Millisecond, "a send to the slow receiver did not end")
}

type countedSends struct {
	mu sync.Mutex
	n  int
}

func (c *countedSends) SendStarted() func(bool) {
	c.add(1)
	return func(bool) { c.add(-1) }
}

func (c *countedSends) add(d int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.n += d
}

func (c *countedSends) running() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.n
}

// A forwarded request that arrives over more than a second is read from a member of the committee, but not from another root.
func TestForwardedRequestIsReadAtThePaceOfAProposal(t *testing.T) {
	f := newProposalIngressFixture(t)
	f.in.streamReadTimeout = 0
	member, _ := f.sender(t, true, false)
	other, _ := f.sender(t, true, false)
	f.gate.current = map[peer.ID]bool{member.ID(): true}
	f.in.SetRootConsensusGate(f.gate)
	received := f.in.ReceivedChannel()
	frame, err := serializeMsg(&abdrc.IrChangeReqMsg{Author: "a", IrChangeReq: &drctypes.IRChangeReq{Partition: 1,
		Requests: []*certification.BlockCertificationRequest{requestWithProof(200_000)}}})
	require.NoError(t, err)
	slowly := func(p *Peer) error {
		s, err := p.CreateStream(t.Context(), f.recv.ID(), ProtocolRootIrChangeReq)
		require.NoError(t, err)
		defer func() { _ = s.Reset() }()
		if _, err = s.Write(frame[:150_000]); err != nil {
			return err
		}
		time.Sleep(1200 * time.Millisecond)
		if _, err = s.Write(frame[150_000:]); err != nil {
			return err
		}
		if err = s.CloseWrite(); err != nil {
			return err
		}
		_, err = io.Copy(io.Discard, s)
		return err
	}
	require.Error(t, slowly(other))
	require.NoError(t, slowly(member))
	select {
	case msg := <-received:
		require.Len(t, msg.(*abdrc.IrChangeReqMsg).IrChangeReq.Requests[0].ZkProof, 200_000)
	case <-time.After(10 * time.Second):
		t.Fatal("the forwarded request was not delivered")
	}
	expectNone(t, received, 100*time.Millisecond, "the other root's request was delivered")
}

// A message of a lower order does not end a newer one, and is not sent after it either.
func TestALateOlderMessageIsNotSent(t *testing.T) {
	n, err := NewShardNetwork(createPeer(t), observability.NOPObservability(), DefaultShardNetworkOptions)
	require.NoError(t, err)
	type send struct {
		ctx context.Context
		to  peer.ID
		end chan struct{}
	}
	sends := make(chan send, 10)
	n.sendData = func(ctx context.Context, _ *Peer, _ string, _ []byte, to peer.ID) error {
		s := send{ctx, to, make(chan struct{})}
		sends <- s
		<-s.end
		return nil
	}
	older, newer := WithSendOrder(t.Context(), 1), WithSendOrder(t.Context(), 2)
	require.NoError(t, n.Send(newer, requestWithProof(2000), "a"))
	a := <-sends
	require.NoError(t, n.Send(older, requestWithProof(1000), "a", "b"))
	b := <-sends
	require.Equal(t, peer.ID("b"), b.to, "it is the newest for the other root")
	time.Sleep(50 * time.Millisecond)
	require.Empty(t, sends)
	require.NoError(t, a.ctx.Err())
	close(a.end)
	close(b.end)
	latest := n.sendProtocols[reflect.TypeOf(&certification.BlockCertificationRequest{})].latest
	require.Eventually(t, func() bool {
		latest.mu.Lock()
		defer latest.mu.Unlock()
		return len(latest.now) == 0
	}, 5*time.Second, time.Millisecond)
	require.NoError(t, n.Send(older, requestWithProof(1000), "a"))
	time.Sleep(50 * time.Millisecond)
	require.Empty(t, sends, "nothing is under way, but the newer one was sent")
}

// Closing the network and the start of a send are decided one after the other: a repeat that started before goes on, and later none does.
func TestNoSendStartsAfterClose(t *testing.T) {
	data := []byte("request")
	begin := func(t *testing.T) (*latestSend, *pendingSend) {
		l := &latestSend{}
		first, _, ok := l.begin(t.Context(), "a", data)
		require.True(t, ok)
		_, _, ok = l.begin(t.Context(), "a", data)
		require.False(t, ok, "it waits")
		return l, first
	}
	t.Run("closed before the first copy fails", func(t *testing.T) {
		l, first := begin(t)
		l.close()
		_, ok := l.end("a", first, true)
		require.False(t, ok)
		require.Empty(t, l.now)
	})
	t.Run("closed after the repeat has started", func(t *testing.T) {
		l, first := begin(t)
		repeat, ok := l.end("a", first, true)
		require.True(t, ok)
		l.close()
		require.NoError(t, repeat.Err())
		_, _, ok = l.begin(t.Context(), "a", data)
		require.False(t, ok)
		_, ok = l.end("a", first, true)
		require.False(t, ok, "and it is the last")
	})
	t.Run("a new message", func(t *testing.T) {
		n, err := NewShardNetwork(createPeer(t), observability.NOPObservability(), DefaultShardNetworkOptions)
		require.NoError(t, err)
		sent := make(chan peer.ID, 10)
		n.sendData = func(_ context.Context, _ *Peer, _ string, _ []byte, to peer.ID) error { sent <- to; return nil }
		require.NoError(t, n.Send(t.Context(), requestWithProof(1000), "a"))
		require.Equal(t, peer.ID("a"), <-sent)
		n.Close()
		require.NoError(t, n.Send(t.Context(), requestWithProof(2000), "a", "b"))
		time.Sleep(50 * time.Millisecond)
		require.Empty(t, sent)
	})
}

// A repeat of a request is not sent beside the first copy while that is under way, and a new request ends the old one. If the first copy
// fails, the repeat goes out at once.
func TestOneRequestAtATimeToEachRoot(t *testing.T) {
	n, err := NewShardNetwork(createPeer(t), observability.NOPObservability(), DefaultShardNetworkOptions)
	require.NoError(t, err)
	type send struct {
		ctx context.Context
		to  peer.ID
		end chan error
	}
	sends := make(chan send, 10)
	n.sendData = func(ctx context.Context, _ *Peer, _ string, _ []byte, to peer.ID) error {
		s := send{ctx, to, make(chan error, 1)}
		sends <- s
		select {
		case err := <-s.end:
			return err
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	none := func() {
		t.Helper()
		select {
		case s := <-sends:
			t.Fatalf("sent to %s", s.to)
		case <-time.After(50 * time.Millisecond):
		}
	}
	first := requestWithProof(500_000)
	require.NoError(t, n.Send(t.Context(), first, "a"))
	a := <-sends
	require.NoError(t, n.Send(t.Context(), requestWithProof(500_000), "a", "b"))
	b := <-sends
	require.Equal(t, peer.ID("b"), b.to, "the other root gets its copy")
	none()
	a.end <- errors.New("lost")
	a = <-sends
	require.Equal(t, peer.ID("a"), a.to)
	none()
	require.NoError(t, n.Send(t.Context(), requestWithProof(500_000), "a"))
	next := requestWithProof(400_000)
	require.NoError(t, n.Send(t.Context(), next, "a"))
	replaced := <-sends
	require.ErrorIs(t, a.ctx.Err(), context.Canceled)
	require.NoError(t, replaced.ctx.Err())
	require.NoError(t, b.ctx.Err())
	none() // the repeat of the old request went with it
	close(replaced.end)
	require.Eventually(t, func() bool {
		require.NoError(t, n.Send(t.Context(), next, "a")) // after the first has ended the same request may go again
		select {
		case s := <-sends:
			close(s.end)
			return true
		case <-time.After(5 * time.Millisecond):
			return false
		}
	}, 5*time.Second, 5*time.Millisecond)
	close(b.end)
}

// Forwarded requests share the budget and the frame limit of the proposals, and only members of the installed committee send them.
func TestForwardedRequestIngress(t *testing.T) {
	f := newProposalIngressFixture(t)
	f.in.SetRootConsensusGate(f.gate)
	received := f.in.ReceivedChannel()
	member, out := f.sender(t, true, false)
	f.gate.current = map[peer.ID]bool{member.ID(): true}
	_, other := f.sender(t, true, false)
	msg := &abdrc.IrChangeReqMsg{Author: "a", IrChangeReq: &drctypes.IRChangeReq{Partition: 1, Requests: []*certification.BlockCertificationRequest{requestWithProof(1000)}}}

	require.NoError(t, other.Send(t.Context(), msg, f.recv.ID()))
	expectNone(t, received, 500*time.Millisecond, "a request of a root outside the installed committee was admitted")
	require.NoError(t, out.Send(t.Context(), msg, f.recv.ID()))
	select {
	case got := <-received:
		require.IsType(t, msg, got)
	case <-time.After(30 * time.Second):
		t.Fatal("the request was not delivered")
	}

	budget := f.in.ingress[0]
	require.Eventually(t, func() bool { return budget.Used() == 0 }, 10*time.Second, time.Millisecond)
	announce := func(protocolID string, length uint64) libp2pNetwork.Stream {
		s, err := member.CreateStream(t.Context(), f.recv.ID(), protocolID)
		require.NoError(t, err)
		t.Cleanup(func() { _ = s.Reset() })
		_, err = s.Write(binary.AppendUvarint(nil, length))
		require.NoError(t, err)
		return s
	}
	refused := func(s libp2pNetwork.Stream) {
		t.Helper()
		require.NoError(t, s.SetReadDeadline(time.Now().Add(10*time.Second)))
		_, err := s.Read(make([]byte, 1))
		require.ErrorIs(t, err, libp2pNetwork.ErrReset)
	}
	refused(announce(ProtocolRootIrChangeReq, abdrc.MaxProposalFrame+1))
	require.Zero(t, budget.Used())
	announce(ProtocolRootIrChangeReq, RootProposalIngressPerPeer)
	require.Eventually(t, func() bool { return budget.Used() == RootProposalIngressPerPeer }, 10*time.Second, time.Millisecond)
	refused(announce(ProtocolRootProposal, RootProposalIngressPerPeer))
	refused(announce(ProtocolRootIrChangeReq, RootProposalIngressPerPeer))
	require.EqualValues(t, RootProposalIngressPerPeer, budget.Used())
}
