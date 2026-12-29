package network

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"reflect"
	"runtime"
	"testing"
	"time"

	libp2pNetwork "github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/peerstore"
	ma "github.com/multiformats/go-multiaddr"
	"github.com/stretchr/testify/require"
	otelmetric "go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/internal/testutils/observability"
	"github.com/unicitynetwork/bft-go-base/types"
	"github.com/unicitynetwork/bft-go-base/types/hex"
)

// farLink is a TCP path to target with the given round trip time and bytes per second in each direction. It returns the address to dial.
func farLink(t *testing.T, target string, rtt time.Duration, rate int) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = l.Close() })
	type chunk struct {
		at   time.Time
		data []byte
	}
	pipe := func(dst, src net.Conn) {
		defer dst.Close()
		chunks := make(chan chunk, 1<<14)
		go func() {
			defer close(chunks)
			busy := time.Now()
			for {
				buf := make([]byte, 32<<10)
				n, err := src.Read(buf)
				if n > 0 {
					if now := time.Now(); busy.Before(now) {
						busy = now
					}
					busy = busy.Add(time.Duration(n) * time.Second / time.Duration(rate))
					chunks <- chunk{busy.Add(rtt / 2), buf[:n]}
				}
				if err != nil {
					return
				}
			}
		}()
		for c := range chunks {
			time.Sleep(time.Until(c.at))
			if _, err := dst.Write(c.data); err != nil {
				_, _ = io.Copy(io.Discard, src)
				return
			}
		}
	}
	go func() {
		for {
			in, err := l.Accept()
			if err != nil {
				return
			}
			out, err := net.Dial("tcp", target)
			if err != nil {
				_ = in.Close()
				continue
			}
			go pipe(out, in)
			go pipe(in, out)
		}
	}()
	return l.Addr().String()
}

// stateOfSize is a state answer whose encoding has exactly size bytes.
func stateOfSize(t *testing.T, size int) *abdrc.StateMsg {
	b := &drctypes.BlockData{Round: 2, Epoch: 1, Payload: &drctypes.Payload{Version: 3, HandoffRecords: [][]byte{{0}}}}
	s := &abdrc.StateMsg{CommittedHead: &abdrc.CommittedBlock{Block: b}}
	raw, err := types.Cbor.Marshal(s)
	require.NoError(t, err)
	// The placeholder payload takes a 1-byte header and 1 byte of data; only its byte-string header grows with its length.
	base := len(raw) - 2
	payload := size - base - 1
	for {
		header := cborBytesHeaderLen(payload)
		next := size - base - header
		if next == payload {
			b.Payload.HandoffRecords[0] = make([]byte, payload)
			return s
		}
		payload = next
	}
}

func cborBytesHeaderLen(n int) int {
	switch {
	case n < 24:
		return 1
	case n < 1<<8:
		return 2
	case n < 1<<16:
		return 3
	case n < 1<<32:
		return 5
	default:
		return 9
	}
}

type stateIngressFixture struct{ *proposalIngressFixture }

func newStateIngressFixture(t *testing.T) stateIngressFixture {
	recv := createPeer(t)
	// A stream handler can log its close after the test has returned; a test logger would then panic. These tests check delivery, not logs.
	in, err := NewLibP2RootConsensusNetwork(recv, 8, time.Second, observability.NOPObservability())
	require.NoError(t, err)
	in.streamReadTimeout = 20 * time.Second
	t.Cleanup(in.Close)
	f := &proposalIngressFixture{in: in, recv: recv, gate: &testGate{known: map[peer.ID]bool{}, eligible: map[peer.ID]bool{}}}
	f.in.SetRootConsensusGate(f.gate)
	return stateIngressFixture{f}
}

func (f stateIngressFixture) budget() *IngressBudget { return f.in.ingress[1] }

// farSender is a root the receiver has asked, over a path with the given round trip time and rate, with the send timeout of a real root.
func (f stateIngressFixture) farSender(t *testing.T, rtt time.Duration, rate int) *LibP2PNetwork {
	p := createPeer(t)
	out, err := NewLibP2RootConsensusNetwork(p, 8, 300*time.Millisecond, observability.NOPObservability())
	require.NoError(t, err)
	port, err := f.recv.MultiAddresses()[0].ValueForProtocol(ma.P_TCP)
	require.NoError(t, err)
	_, port, err = net.SplitHostPort(farLink(t, "127.0.0.1:"+port, rtt, rate))
	require.NoError(t, err)
	far, err := ma.NewMultiaddr("/ip4/127.0.0.1/tcp/" + port)
	require.NoError(t, err)
	p.Network().Peerstore().AddAddrs(f.recv.ID(), []ma.Multiaddr{far}, peerstore.PermanentAddrTTL)
	require.NoError(t, p.host.Connect(t.Context(), peer.AddrInfo{ID: f.recv.ID()}))
	f.gate.mu.Lock()
	f.gate.known[p.ID()] = true
	f.gate.mu.Unlock()
	return out
}

func expectState(t *testing.T, ch <-chan any, size int, wait time.Duration) {
	t.Helper()
	select {
	case m := <-ch:
		requireState(t, m, size)
	case <-time.After(wait):
		t.Fatal("the state was not delivered")
	}
}

// awaitState waits for the state answer itself: the size and rate are what these tests check. The five-minute timeout is only a guard
// against a hung test, not a time limit the test checks.
func awaitState(t *testing.T, ch <-chan any, size int) {
	t.Helper()
	select {
	case m := <-ch:
		requireState(t, m, size)
	case <-time.After(5 * time.Minute):
		t.Fatal("within 5 minutes the state answer was not delivered")
	}
}

func requireState(t *testing.T, m any, size int) {
	t.Helper()
	require.IsType(t, &abdrc.StateMsg{}, m)
	require.InDelta(t, size, len(m.(*abdrc.StateMsg).CommittedHead.Block.Payload.HandoffRecords[0]), 1024)
}

// #1819: a state answer over the limit is refused from its declared length, on both sides.
func TestStateAnswerOverTheLimit(t *testing.T) {
	f := newStateIngressFixture(t)
	received := f.in.ReceivedChannel()
	asked, out := f.sender(t, true, false)
	for _, test := range []struct {
		protocol string
		limit    uint64
	}{
		{ProtocolRootStateReq, abdrc.MaxStateRequestFrame},
		{ProtocolRootStateResp, abdrc.MaxStateFrame},
		{ProtocolRootCommitCertReq, abdrc.MaxStateRequestFrame},
		{ProtocolRootCommitCertResp, abdrc.MaxCommitCertFrame},
	} {
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		s, err := asked.CreateStream(t.Context(), f.recv.ID(), test.protocol)
		require.NoError(t, err)
		_, err = s.Write(binary.AppendUvarint(nil, test.limit+1))
		require.NoError(t, err)
		start := time.Now()
		_ = s.SetReadDeadline(time.Now().Add(10 * time.Second))
		_, err = s.Read(make([]byte, 1))
		require.Error(t, err)
		require.Less(t, time.Since(start), 4*time.Second, "%s: the stream was reset, not left to a deadline: %v", test.protocol, err)
		runtime.ReadMemStats(&after)
		require.Less(t, after.TotalAlloc-before.TotalAlloc, uint64(32<<20), test.protocol)
		require.Zero(t, f.budget().Used())
	}
	expectNone(t, received, 300*time.Millisecond, "an oversized frame was delivered")

	large := &abdrc.CommitCertMsg{CommitQc: &drctypes.QuorumCert{Signatures: map[string]hex.Bytes{"a": make([]byte, abdrc.MaxCommitCertFrame)}}}
	require.ErrorIs(t, out.Send(t.Context(), large, f.recv.ID()), ErrFrameTooLarge, "the sender says so too")
}

// #1819: a frame over the limit is counted, so that an operator sees why a root does not catch up.
func TestRefusedFramesAreCounted(t *testing.T) {
	obs := observability.Default(t)
	reader := metric.NewManualReader()
	recv, asked := createPeer(t), createPeer(t)
	in, err := NewLibP2RootConsensusNetwork(recv, 8, time.Second, meteredObservability{obs, metric.NewMeterProvider(metric.WithReader(reader))})
	require.NoError(t, err)
	t.Cleanup(in.Close)
	in.SetRootConsensusGate(&testGate{known: map[peer.ID]bool{asked.ID(): true}})
	asked.Network().Peerstore().AddAddrs(recv.ID(), recv.MultiAddresses(), peerstore.PermanentAddrTTL)
	s, err := asked.CreateStream(t.Context(), recv.ID(), ProtocolRootStateResp)
	require.NoError(t, err)
	_, err = s.Write(binary.AppendUvarint(nil, abdrc.MaxStateFrame+1))
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		var all metricdata.ResourceMetrics
		require.NoError(t, reader.Collect(t.Context(), &all))
		for _, scope := range all.ScopeMetrics {
			for _, m := range scope.Metrics {
				if sum, ok := m.Data.(metricdata.Sum[int64]); ok && m.Name == "p2p.refused_frames" {
					protocol, _ := sum.DataPoints[0].Attributes.Value("protocol")
					reason, _ := sum.DataPoints[0].Attributes.Value("reason")
					return sum.DataPoints[0].Value == 1 && protocol.AsString() == ProtocolRootStateResp && reason.AsString() == "size"
				}
			}
		}
		return false
	}, 10*time.Second, 10*time.Millisecond)
}

type meteredObservability struct {
	Observability
	meters *metric.MeterProvider
}

func (o meteredObservability) Meter(name string, options ...otelmetric.MeterOption) otelmetric.Meter {
	return o.meters.Meter(name, options...)
}

// #1819: only the answer of a root that was asked is read.
func TestStateAnswerOfARootNotAsked(t *testing.T) {
	f := newStateIngressFixture(t)
	received := f.in.ReceivedChannel()
	_, stranger := f.sender(t, false, true)
	_, asked := f.sender(t, true, false)
	require.NoError(t, stranger.Send(t.Context(), stateOfSize(t, 4096), f.recv.ID()))
	expectNone(t, received, 500*time.Millisecond, "a state nobody asked for was read")
	require.NoError(t, asked.Send(t.Context(), stateOfSize(t, 4096), f.recv.ID()))
	expectState(t, received, 4096, 10*time.Second)
}

// The largest supported state arrives.
func TestStateAnswerOfTheMaximumSize(t *testing.T) {
	if testing.Short() {
		t.Skip("moves a 512 MiB frame")
	}
	f := newStateIngressFixture(t)
	received := f.in.ReceivedChannel()
	_, out := f.sender(t, true, false)
	require.NoError(t, out.Send(t.Context(), stateOfSize(t, abdrc.MaxStateFrame), f.recv.ID()))
	awaitState(t, received, abdrc.MaxStateFrame)
}

// #1819: with fixed deadlines of 300 ms to send and a second to read, a state of a megabyte never reached a root 100 ms away.
func TestStateAnswerReachesAFarRoot(t *testing.T) {
	for _, test := range []struct {
		rtt        time.Duration
		rate, size int
	}{
		{300 * time.Millisecond, 125_000_000, 8 << 20},
		{100 * time.Millisecond, 4 << 20, 16 << 20},
	} {
		t.Run(fmt.Sprintf("%d MiB, %v, %d MB per s", test.size>>20, test.rtt, test.rate/1_000_000), func(t *testing.T) {
			t.Parallel()
			f := newStateIngressFixture(t)
			f.in.streamReadTimeout = time.Second
			received := f.in.ReceivedChannel()
			out := f.farSender(t, test.rtt, test.rate)
			start := time.Now()
			require.NoError(t, out.Send(t.Context(), stateOfSize(t, test.size), f.recv.ID()))
			awaitState(t, received, test.size)
			t.Log(time.Since(start))
		})
	}
}

// A sender slower than the minimum rate is cut off and its reservation released, however steadily it sends.
func TestStateAnswerOfASlowSender(t *testing.T) {
	const grace, rate = 500 * time.Millisecond, 1 << 20
	recv := createPeer(t)
	in, err := NewLibP2PNetwork(recv, 1, observability.Default(t))
	require.NoError(t, err)
	budget := NewIngressBudget(64<<20, 64<<20)
	require.NoError(t, in.registerReceiveProtocol(ReceiveProtocolDescription{ProtocolID: ProtocolRootStateResp, TypeFn: func() any { return &abdrc.StateMsg{} },
		MaxFrameSize: 32 << 20, Ingress: budget, Grace: grace, MinRate: rate}))
	t.Cleanup(in.Close)
	send := createPeer(t)
	send.Network().Peerstore().AddAddrs(recv.ID(), recv.MultiAddresses(), peerstore.PermanentAddrTTL)
	s, err := send.CreateStream(t.Context(), recv.ID(), ProtocolRootStateResp)
	require.NoError(t, err)
	start := time.Now()
	_, err = s.Write(binary.AppendUvarint(nil, 32<<20))
	require.NoError(t, err)
	require.Eventually(t, func() bool { return budget.Used() == 32<<20 }, 5*time.Second, time.Millisecond)
	sent := 0
	for budget.Used() > 0 && time.Since(start) < 20*time.Second { // a quarter of the rate
		n, _ := s.Write(make([]byte, rate/80))
		sent += n
		time.Sleep(50 * time.Millisecond)
	}
	require.Zero(t, budget.Used())
	require.Less(t, time.Since(start), 10*time.Second)
	require.Greater(t, sent, 0)
	expectNone(t, in.ReceivedChannel(), 100*time.Millisecond, "a part of a state was delivered")
}

// Roots that announce large answers take room only for what they send, and cannot keep the answers of another root out.
func TestAnnouncedStateAnswersKeepNobodyOut(t *testing.T) {
	f := newStateIngressFixture(t)
	received := f.in.ReceivedChannel()
	const roots, streams = 3, 4
	for range roots {
		p, _ := f.sender(t, true, false)
		for range streams {
			s, err := p.CreateStream(t.Context(), f.recv.ID(), ProtocolRootStateResp)
			require.NoError(t, err)
			t.Cleanup(func() { _ = s.Reset() })
			_, err = s.Write(append(binary.AppendUvarint(nil, abdrc.MaxStateFrame), make([]byte, 100<<10)...))
			require.NoError(t, err)
		}
	}
	wantUsed := int64(roots * streams * chargeStep)
	// The receiver cuts these streams off after RootStateGrace, so what has not been reserved by then never will be.
	for deadline := time.Now().Add(2 * RootStateGrace); ; time.Sleep(time.Millisecond) {
		used := f.budget().Used()
		require.LessOrEqual(t, used, wantUsed, "announced answers reserved more than their share")
		if used == wantUsed {
			break
		}
		require.True(t, time.Now().Before(deadline), "announced answers reserved %d of %d bytes", used, wantUsed)
	}
	_, out := f.sender(t, true, false)
	for _, size := range []int{4096, 24 << 20} {
		// The answer before can arrive a moment before its sender is done with it, and a peer gets one at a time.
		err := out.Send(t.Context(), stateOfSize(t, size), f.recv.ID())
		for deadline := time.Now().Add(time.Minute); errors.Is(err, ErrSendLimit) && time.Now().Before(deadline); {
			time.Sleep(time.Millisecond)
			err = out.Send(t.Context(), stateOfSize(t, size), f.recv.ID())
		}
		require.NoError(t, err)
		awaitState(t, received, size)
	}
}

func TestStateAnswerAfterOtherRootsFillTheirShares(t *testing.T) {
	b := newStateIngressFixture(t).budget()
	for i := range 5 {
		c := ingressCharge{peer: peer.ID(fmt.Sprint(i))}
		for b.grow(&c, chargeStep) == nil {
		}
		defer b.release(c)
	}
	// The sixth root can still use part of the shared pool for a larger answer.
	answer := ingressCharge{peer: "next"}
	defer func() { b.release(answer) }()
	for range 24 {
		require.NoError(t, b.grow(&answer, chargeStep), "after %d bytes", answer.n)
	}
}

func TestStateFollowerHasOwnSendPlace(t *testing.T) {
	f := newStateIngressFixture(t)
	f.in.SetStateFollowers([]peer.ID{"follower"})
	limit := f.in.sendProtocols[reflect.TypeOf(abdrc.StateMsg{})].limit
	for i := range RootStateStrangers {
		send, err := limit.begin(peer.ID(fmt.Sprint(i)))
		require.NoError(t, err)
		defer send.end()
	}
	_, err := limit.begin("unknown")
	require.ErrorIs(t, err, ErrSendLimit)
	send, err := limit.begin("follower")
	require.NoError(t, err)
	defer send.end()
	_, err = limit.begin("follower")
	require.ErrorIs(t, err, ErrSendLimit)
	require.False(t, f.in.rootGate.knownRoot("follower"))
}

// Every root has its own share of a budget whatever the others hold, and never more of the shared part than is still free.
func TestSharedBudget(t *testing.T) {
	const shared, own = 1000, 10
	b := NewSharedBudget(shared, own)
	fill := func(p peer.ID) (c ingressCharge) {
		c.peer = p
		for b.grow(&c, 1) == nil {
		}
		return c
	}
	first := fill("a")
	require.EqualValues(t, own+shared/2, first.n)
	second := fill("b")
	require.EqualValues(t, own+shared/4, second.n)
	b.release(first)
	first = fill("a")
	require.EqualValues(t, own+(shared-shared/4)/2, first.n)
	b.release(first)
	b.release(second)
	require.Zero(t, b.Used())
	require.Zero(t, b.usedGeneral)
	require.Empty(t, b.peers)

	var held []ingressCharge
	for i := range 40 {
		c := fill(peer.ID(fmt.Sprint(i)))
		require.GreaterOrEqual(t, c.n, int64(own))
		held = append(held, c)
	}
	require.LessOrEqual(t, b.usedGeneral, int64(shared))
	for i, c := range held { // in parts and in another order
		half := c
		half.n /= 2
		b.release(half)
		held[i].n -= half.n
	}
	for _, c := range held {
		b.release(c)
	}
	require.Zero(t, b.Used())
	require.Zero(t, b.usedGeneral)
}

// One message for one admission: a second frame on the same stream is not read.
func TestOneStateAnswerPerStream(t *testing.T) {
	f := newStateIngressFixture(t)
	received := f.in.ReceivedChannel()
	p, _ := f.sender(t, true, false)
	s, err := p.CreateStream(t.Context(), f.recv.ID(), ProtocolRootStateResp)
	require.NoError(t, err)
	frame, err := serializeMsg(stateOfSize(t, 4096))
	require.NoError(t, err)
	_, _ = s.Write(append(frame, frame...))
	expectState(t, received, 4096, 4*time.Second)
	expectNone(t, received, 500*time.Millisecond, "a second answer was read")
	require.Eventually(t, func() bool { return f.budget().Used() == 0 }, 4*time.Second, time.Millisecond)
}

// A peer that does not read keeps one answer in the memory of the sender, and peers that are no root keep no place of a root.
func TestStateAnswersBeingSentAreLimited(t *testing.T) {
	p := createPeer(t)
	out, err := NewLibP2RootConsensusNetwork(p, 8, 300*time.Millisecond, observability.Default(t))
	require.NoError(t, err)
	t.Cleanup(out.Close)
	gate := &testGate{known: map[peer.ID]bool{}}
	out.SetRootConsensusGate(gate)
	release := make(chan struct{})
	receiver := func(known bool) peer.ID {
		recv := createPeer(t)
		recv.RegisterProtocolHandler(ProtocolRootStateResp, func(s libp2pNetwork.Stream) { <-release; _ = s.Reset() })
		p.Network().Peerstore().AddAddrs(recv.ID(), recv.MultiAddresses(), peerstore.PermanentAddrTTL)
		gate.mu.Lock()
		defer gate.mu.Unlock()
		gate.known[recv.ID()] = known
		return recv.ID()
	}
	state := stateOfSize(t, 24<<20) // more than the buffers of the connection take
	protocol := out.sendProtocols[reflect.TypeOf(state)]
	protocol.timeout = 5 * time.Minute // none is given up during the test
	limit := NewSendLimit(gate.KnownRoot, RootStateStrangers, NewSharedBudget(128<<20, 4<<20))
	protocol.limit = limit // the same with room for five of these states
	strangers := []peer.ID{receiver(false), receiver(false), receiver(false)}
	for i, id := range strangers {
		err := out.Send(t.Context(), state, id)
		if i < RootStateStrangers {
			require.NoError(t, err)
			require.ErrorIs(t, out.Send(t.Context(), state, id), ErrSendLimit, "one at a time")
		} else {
			require.ErrorIs(t, err, ErrSendLimit)
		}
	}
	for range 3 {
		root := receiver(true)
		require.NoError(t, out.Send(t.Context(), state, root))
		require.ErrorIs(t, out.Send(t.Context(), state, root), ErrSendLimit)
	}
	require.EqualValues(t, 5*(24<<20), limit.bytes.Used()/(1<<20)*(1<<20))
	require.ErrorIs(t, out.Send(t.Context(), state, receiver(true)), ErrSendLimit, "the bytes of all are limited")
	close(release)
	allFree := func() bool {
		limit.mu.Lock()
		defer limit.mu.Unlock()
		return limit.bytes.Used() == 0 && len(limit.busy) == 0 && limit.strangers == RootStateStrangers
	}
	require.Eventually(t, allFree, 10*time.Second, 10*time.Millisecond)
	require.NoError(t, out.Send(t.Context(), state, strangers[2]))
	require.Eventually(t, allFree, 10*time.Second, 10*time.Millisecond)
}

// The certificate of the largest supported committee, both of its parts signed by all, fits its frame with a wide margin.
func TestCommitCertificateFitsItsFrame(t *testing.T) {
	const members = 256
	qc := &drctypes.QuorumCert{VoteInfo: &drctypes.RoundInfo{CurrentRootHash: make([]byte, 32)}, Signatures: map[string]hex.Bytes{},
		LedgerCommitInfo: &types.UnicitySeal{Version: 1, Hash: make([]byte, 32), PreviousHash: make([]byte, 32), Signatures: map[string]hex.Bytes{}}}
	for i := range members {
		id := fmt.Sprintf("%053d", i)
		qc.Signatures[id], qc.LedgerCommitInfo.Signatures[id] = make([]byte, 65), make([]byte, 65)
	}
	raw, err := types.Cbor.Marshal(&abdrc.CommitCertMsg{CommitQc: qc})
	require.NoError(t, err)
	require.Less(t, len(raw), abdrc.MaxCommitCertFrame/3)
}
