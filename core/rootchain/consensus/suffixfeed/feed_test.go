package suffixfeed

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/host"
	libp2pnetwork "github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/peerstore"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/metric"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-core/internal/testutils/observability"
	"github.com/unicitynetwork/bft-go-base/types"
)

type testHost struct{ host.Host }

func (h testHost) CreateStream(ctx context.Context, id peer.ID, p string) (libp2pnetwork.Stream, error) {
	return h.NewStream(ctx, id, protocol.ID(p))
}

func newHost(t *testing.T) testHost {
	h, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = h.Close() })
	return testHost{h}
}

// know gives h the address of other, as a trust base and the bootstrap peers do, without a connection.
func (h testHost) know(other testHost) {
	h.Peerstore().AddAddrs(other.ID(), other.Addrs(), peerstore.PermanentAddrTTL)
}

func observations(t *testing.T, from, to uint64) storage.ReplayInputs {
	set := storage.ReplayInputs{Epoch: 2, Round: to}
	for round := from; round <= to; round++ {
		block, state := make([]byte, 32), make([]byte, 32)
		binary.BigEndian.PutUint64(block, round)
		binary.BigEndian.PutUint64(state, round)
		ir := &types.InputRecord{BlockHash: block, Hash: state, RoundNumber: round}
		tr := &certification.TechnicalRecord{Round: round, Epoch: 2, Leader: "root", StatHash: []byte{1}, FeeHash: []byte{2}}
		trHash, err := tr.Hash()
		require.NoError(t, err)
		set.Inputs = append(set.Inputs, storage.ObservationInput{RootEpoch: 2, RootRound: round, ParentRound: round - 1, RootUCTime: 1000 + round,
			BlockHash: [32]byte(block), StateRoot: [32]byte(state), ShardRound: round, Proof: &storage.ObservationProof{IR: ir, TR: tr,
				UC: &types.UnicityCertificate{Version: 1, InputRecord: ir, TRHash: trHash, UnicitySeal: &types.UnicitySeal{Version: 1, Epoch: 2, RootChainRoundNumber: round}}}})
	}
	return set
}

func newServer(t *testing.T, export Export, member func(peer.ID) bool) *Server {
	s, err := NewServer(export, member, observability.Default(t))
	require.NoError(t, err)
	return s
}

func serve(t *testing.T, h testHost, export Export, member bool) {
	h.SetStreamHandler(ProtocolID, newServer(t, export, func(peer.ID) bool { return member }).Handler)
}

func TestObservationsOfTheRootsOfTheMoment(t *testing.T) {
	asking, old, current, silent := newHost(t), newHost(t), newHost(t), newHost(t)
	for _, h := range []testHost{old, current, silent} {
		asking.know(h)
	}
	var asked [4]uint64
	serve(t, current, func(fromEpoch, fromRound, toEpoch, toRound uint64) (storage.ReplayInputs, error) {
		asked = [4]uint64{fromEpoch, fromRound, toEpoch, toRound}
		return observations(t, fromRound, toRound), nil
	}, true)
	committee := []peer.ID{old.ID()}
	require.NoError(t, old.Close())
	_, err := Sources(asking, committee, committee)[0].SuffixObservations(t.Context(), 2, 10, 2, 12)
	require.ErrorIs(t, err, consensus.ErrSuffixSourceUnreachable)

	committee = []peer.ID{old.ID(), current.ID(), silent.ID()}
	require.NoError(t, asking.Connect(t.Context(), peer.AddrInfo{ID: current.ID()}))
	for range 8 {
		sources := Sources(asking, committee, committee)
		require.Len(t, sources, 3)
		require.Equal(t, current.ID().String(), sources[0].(source).Name(), "a connected root is asked first")
		for range 3 { // one range after the other, as a deep gap is
			got, err := sources[0].SuffixObservations(t.Context(), 2, 10, 2, 12)
			require.NoError(t, err)
			require.Len(t, got.Inputs, 3)
			for i, want := range observations(t, 10, 12).Inputs {
				require.Equal(t, want.ID(), got.Inputs[i].ID())
			}
			require.Equal(t, [4]uint64{2, 10, 2, 12}, asked)
		}
	}
	_, err = source{host: asking, root: silent.ID()}.SuffixObservations(t.Context(), 2, 10, 2, 12)
	require.ErrorIs(t, err, consensus.ErrSuffixSourceUnreachable, "a root of an older version does not know the protocol")
}

func TestObservationsOfTheLargestRange(t *testing.T) {
	asking, root := newHost(t), newHost(t)
	asking.know(root)
	set := observations(t, 1, storage.MaxReplayInputs)
	serve(t, root, func(_, _, _, _ uint64) (storage.ReplayInputs, error) { return set, nil }, false)
	got, err := source{host: asking, root: root.ID()}.SuffixObservations(t.Context(), 2, 1, 2, storage.MaxReplayInputs)
	require.NoError(t, err)
	require.Len(t, got.Inputs, storage.MaxReplayInputs)
}

func TestObservationsRefused(t *testing.T) {
	asking, root := newHost(t), newHost(t)
	asking.know(root)
	unproved := observations(t, 10, 12)
	unproved.Inputs[1].Proof = nil
	refused := func(export Export) error {
		serve(t, root, export, true)
		_, err := source{host: asking, root: root.ID()}.SuffixObservations(t.Context(), 2, 10, 2, 12)
		require.Error(t, err)
		require.NotErrorIs(t, err, consensus.ErrSuffixSourceUnreachable)
		return err
	}
	require.ErrorIs(t, refused(func(_, _, _, _ uint64) (storage.ReplayInputs, error) { return unproved, nil }), storage.ErrObservationUnproven)
	require.ErrorIs(t, refused(func(_, _, _, _ uint64) (storage.ReplayInputs, error) {
		return storage.ReplayInputs{Epoch: 2, Round: 12}, nil
	}), storage.ErrReplayBounds)
	err := refused(func(_, _, _, _ uint64) (storage.ReplayInputs, error) {
		return storage.ReplayInputs{}, errors.New("not\nhere " + strings.Repeat("x", 5000))
	})
	require.ErrorContains(t, err, "the root answers: not here xx")
	require.Less(t, len(err.Error()), 300)

	// an answer over the limit is refused from its length
	root.SetStreamHandler(ProtocolID, func(st libp2pnetwork.Stream) {
		_, _ = readFrame(st, maxRequestBytes)
		_, _ = st.Write(binary.BigEndian.AppendUint32(nil, maxResponseBytes+1))
	})
	_, err = source{host: asking, root: root.ID()}.SuffixObservations(t.Context(), 2, 10, 2, 12)
	require.ErrorContains(t, err, "the limit is")
}

// openWithoutRequest opens a stream to root and never completes the request.
func openWithoutRequest(t *testing.T, from, root testHost) {
	from.know(root)
	st, err := from.CreateStream(t.Context(), root.ID(), ProtocolID)
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Reset() })
	_, err = st.Write([]byte{0})
	require.NoError(t, err)
}

func (s *Server) serving() (all, guests int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.busy), s.guests
}

func ask(t *testing.T, from, root testHost) error {
	from.know(root)
	_, err := source{host: from, root: root.ID()}.SuffixObservations(t.Context(), 2, 10, 2, 12)
	return err
}

// Whatever the other members and the unknown peers do, a member has its place.
func TestEveryMemberHasItsPlace(t *testing.T) {
	root, member := newHost(t), newHost(t)
	guests := map[peer.ID]bool{}
	s := newServer(t, func(_, _, _, _ uint64) (storage.ReplayInputs, error) { return observations(t, 10, 12), nil },
		func(id peer.ID) bool { return !guests[id] })
	const others = 10
	var silent []testHost
	for i := range others + guestSlots {
		h := newHost(t)
		guests[h.ID()] = i >= others
		silent = append(silent, h)
	}
	root.SetStreamHandler(ProtocolID, s.Handler)
	start := time.Now()
	for _, h := range silent {
		openWithoutRequest(t, h, root)
	}
	require.Eventually(t, func() bool { all, n := s.serving(); return all == others+guestSlots && n == guestSlots }, requestDeadline, time.Millisecond)
	require.NoError(t, ask(t, member, root))
	require.Error(t, ask(t, silent[0], root), "one request at a time")
	require.Eventually(t, func() bool { all, n := s.serving(); return all == 0 && n == 0 }, 2*requestDeadline, time.Millisecond)
	require.Less(t, time.Since(start), 2*requestDeadline, "a stream without a request keeps its place for a short time")
	require.NoError(t, ask(t, silent[0], root))
}

// Peers the server does not know share few places and are served slowly.
func TestUnknownPeersShareFewPlaces(t *testing.T) {
	root, late := newHost(t), newHost(t)
	hold := make(chan struct{})
	s := newServer(t, func(_, _, _, _ uint64) (storage.ReplayInputs, error) {
		<-hold
		return observations(t, 10, 12), nil
	}, func(peer.ID) bool { return false })
	root.SetStreamHandler(ProtocolID, s.Handler)
	results := make(chan error, guestSlots)
	for range guestSlots {
		h := newHost(t)
		go func() { results <- ask(t, h, root) }()
	}
	require.Eventually(t, func() bool { _, n := s.serving(); return n == guestSlots }, 10*time.Second, time.Millisecond)
	require.Error(t, ask(t, late, root))
	close(hold)
	for range guestSlots {
		require.NoError(t, <-results)
	}
	require.NoError(t, ask(t, late, root))

	var sent bytes.Buffer
	start := time.Now()
	body := bytes.Repeat([]byte{7}, 3*guestPiece+1)
	require.NoError(t, writeFrame(slowWriter{&sent}, body))
	require.Equal(t, body, sent.Bytes()[4:])
	require.GreaterOrEqual(t, time.Since(start), time.Duration(len(body))*time.Second/guestRate)
	// the slowest answer is complete before the client gives up
	require.Less(t, guestPause+maxResponseBytes*time.Second/guestRate, exchangeDeadline*3/4)
}

func TestARequestOverTheLimitIsRefused(t *testing.T) {
	asking, root := newHost(t), newHost(t)
	s := newServer(t, func(_, _, _, _ uint64) (storage.ReplayInputs, error) {
		t.Error("served")
		return storage.ReplayInputs{}, nil
	}, func(peer.ID) bool { return true })
	served := make(chan error, 1)
	root.SetStreamHandler(ProtocolID, func(st libp2pnetwork.Stream) {
		served <- s.serve(asking.ID(), true, st)
		_ = st.Reset()
	})
	asking.know(root)
	st, err := asking.CreateStream(t.Context(), root.ID(), ProtocolID)
	require.NoError(t, err)
	require.NoError(t, writeFrame(st, make([]byte, maxRequestBytes+1)))
	require.ErrorContains(t, <-served, "the limit is")
}

// Through the server: an unknown peer waits, gets its answer slowly, and a request that is refused is counted under the documented name.
func TestAnUnknownPeerOverTheServer(t *testing.T) {
	root, guest := newHost(t), newHost(t)
	set := observations(t, 1, 1200)
	raw, err := set.Encode()
	require.NoError(t, err)
	require.Greater(t, len(raw), guestRate/2, "large enough to see the rate")
	reader := sdkmetric.NewManualReader()
	exporting, goOn := make(chan time.Time, 1), make(chan struct{})
	s, err := NewServer(func(_, _, _, _ uint64) (storage.ReplayInputs, error) {
		exporting <- time.Now()
		<-goOn
		return set, nil
	}, func(peer.ID) bool { return false }, testObservability{provider: sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)), log: slog.New(slog.DiscardHandler)})
	require.NoError(t, err)
	root.SetStreamHandler(ProtocolID, s.Handler)

	start := time.Now()
	answered := make(chan error, 1)
	guest.know(root)
	go func() {
		_, err := source{host: guest, root: root.ID()}.SuffixObservations(t.Context(), 2, 1, 2, 1200)
		answered <- err
	}()
	require.GreaterOrEqual(t, (<-exporting).Sub(start), guestPause)
	require.Error(t, ask(t, guest, root), "one request at a time")
	count := func() (name string, n int64) {
		var out metricdata.ResourceMetrics
		require.NoError(t, reader.Collect(t.Context(), &out))
		for _, scope := range out.ScopeMetrics {
			for _, m := range scope.Metrics {
				for _, p := range m.Data.(metricdata.Sum[int64]).DataPoints {
					name, n = m.Name, n+p.Value
				}
			}
		}
		return name, n
	}
	require.Eventually(t, func() bool { _, n := count(); return n == 1 }, 10*time.Second, 10*time.Millisecond)
	name, _ := count()
	require.Equal(t, "rootchain.observations.refused_requests", name)
	start = time.Now()
	close(goOn)
	require.NoError(t, <-answered)
	require.GreaterOrEqual(t, time.Since(start), time.Duration(len(raw)-guestPiece)*time.Second/guestRate)
}

// A bootstrap peer counts as a root once it is seen to speak the protocol, and is asked after the connected roots until then.
func TestABootstrapPeerMayBeNoRoot(t *testing.T) {
	asking, member, root, other := newHost(t), newHost(t), newHost(t), newHost(t)
	serve(t, root, nil, true)
	peers := []peer.ID{other.ID(), root.ID(), member.ID()}
	for _, h := range []testHost{member, root, other} {
		asking.know(h)
	}
	state := func() (roots, connected int) {
		for _, s := range Sources(asking, peers, []peer.ID{member.ID()}) {
			if s.(source).IsRoot() {
				roots++
			}
			if s.(source).Connected() {
				connected++
			}
		}
		return roots, connected
	}
	roots, connected := state()
	require.Equal(t, [2]int{1, 0}, [2]int{roots, connected})
	for _, h := range []testHost{member, root, other} {
		require.NoError(t, asking.Connect(t.Context(), peer.AddrInfo{ID: h.ID()}))
	}
	require.Eventually(t, func() bool { roots, connected := state(); return roots == 2 && connected == 2 }, 10*time.Second, 10*time.Millisecond)
	for range 20 {
		sources := Sources(asking, peers, []peer.ID{member.ID()})
		require.Len(t, sources, 3)
		require.Equal(t, other.ID(), sources[2].(source).root, "asked last")
	}
}

// What is not served is counted, and logged once in a while.
func TestRefusedRequestsAreReported(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	var logged bytes.Buffer
	s, err := NewServer(nil, nil, testObservability{provider: sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)), log: slog.New(slog.NewTextHandler(&logged, nil))})
	require.NoError(t, err)
	s.report("a", true, errOneAtATime)
	s.report("b", false, errGuestsFull)
	s.report("b", false, errGuestsFull)
	s.report("c", false, errors.New("no request"))
	var out metricdata.ResourceMetrics
	require.NoError(t, reader.Collect(t.Context(), &out))
	got := map[string]int64{}
	for _, p := range out.ScopeMetrics[0].Metrics[0].Data.(metricdata.Sum[int64]).DataPoints {
		reason, _ := p.Attributes.Value("reason")
		known, _ := p.Attributes.Value("known")
		got[fmt.Sprint(reason.AsString(), known.AsBool())] = p.Value
	}
	require.Equal(t, map[string]int64{"busytrue": 1, "busyfalse": 2, "failedfalse": 1}, got)
	require.Equal(t, 1, strings.Count(logged.String(), "was not served"))
}

type testObservability struct {
	provider metric.MeterProvider
	log      *slog.Logger
}

func (o testObservability) Logger() *slog.Logger { return o.log }

func (o testObservability) Meter(name string, opts ...metric.MeterOption) metric.Meter {
	return o.provider.Meter(name, opts...)
}

func TestSourcesAreAskedInRandomOrder(t *testing.T) {
	asking := newHost(t)
	roots := []peer.ID{"a", "b", "c", "d"}
	first := map[string]bool{}
	for range 200 {
		sources := Sources(asking, roots, roots)
		var ids []peer.ID
		for _, s := range sources {
			ids = append(ids, s.(source).root)
		}
		first[string(ids[0])] = true
		slices.Sort(ids)
		require.Equal(t, roots, ids)
	}
	require.Len(t, first, 4)
	require.Equal(t, []peer.ID{"a", "b", "c", "d"}, roots)
}
