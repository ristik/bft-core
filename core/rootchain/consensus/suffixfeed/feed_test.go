package suffixfeed

import (
	"context"
	"encoding/binary"
	"errors"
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

	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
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

func serve(h testHost, export Export, member bool) *Server {
	s := NewServer(export, func(peer.ID) bool { return member })
	h.SetStreamHandler(ProtocolID, s.Handler)
	return s
}

func TestObservationsOfTheRootsOfTheMoment(t *testing.T) {
	asking, old, current, silent := newHost(t), newHost(t), newHost(t), newHost(t)
	for _, h := range []testHost{old, current, silent} {
		asking.know(h)
	}
	var asked [4]uint64
	serve(current, func(fromEpoch, fromRound, toEpoch, toRound uint64) (storage.ReplayInputs, error) {
		asked = [4]uint64{fromEpoch, fromRound, toEpoch, toRound}
		return observations(t, fromRound, toRound), nil
	}, true)
	committee := []peer.ID{old.ID()}
	require.NoError(t, old.Close())
	_, err := Sources(asking, committee)[0].SuffixObservations(t.Context(), 2, 10, 2, 12)
	require.ErrorIs(t, err, consensus.ErrSuffixSourceUnreachable)

	committee = []peer.ID{old.ID(), current.ID(), silent.ID()}
	require.NoError(t, asking.Connect(t.Context(), peer.AddrInfo{ID: current.ID()}))
	for range 8 {
		sources := Sources(asking, committee)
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
	serve(root, func(_, _, _, _ uint64) (storage.ReplayInputs, error) { return set, nil }, false)
	got, err := source{host: asking, root: root.ID()}.SuffixObservations(t.Context(), 2, 1, 2, storage.MaxReplayInputs)
	require.NoError(t, err)
	require.Len(t, got.Inputs, storage.MaxReplayInputs)
}

func TestObservationsRefused(t *testing.T) {
	asking, root := newHost(t), newHost(t)
	asking.know(root)
	unproved := observations(t, 10, 12)
	unproved.Inputs[1].Proof = nil
	ask := func(export Export) error {
		serve(root, export, true)
		_, err := source{host: asking, root: root.ID()}.SuffixObservations(t.Context(), 2, 10, 2, 12)
		require.Error(t, err)
		require.NotErrorIs(t, err, consensus.ErrSuffixSourceUnreachable)
		return err
	}
	require.ErrorIs(t, ask(func(_, _, _, _ uint64) (storage.ReplayInputs, error) { return unproved, nil }), storage.ErrObservationUnproven)
	require.ErrorIs(t, ask(func(_, _, _, _ uint64) (storage.ReplayInputs, error) {
		return storage.ReplayInputs{Epoch: 2, Round: 12}, nil
	}), storage.ErrReplayBounds)
	err := ask(func(_, _, _, _ uint64) (storage.ReplayInputs, error) {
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

// Any root is served, but the others do not take the room of the members, and one peer does not take all of it.
func TestObservationsHaveRoomForMembers(t *testing.T) {
	root, guest, other, member := newHost(t), newHost(t), newHost(t), newHost(t)
	hold := make(chan struct{})
	s := NewServer(func(_, _, _, _ uint64) (storage.ReplayInputs, error) {
		<-hold
		return observations(t, 10, 12), nil
	}, func(id peer.ID) bool { return id == member.ID() })
	root.SetStreamHandler(ProtocolID, s.Handler)
	results := make(chan error, 16)
	ask := func(h testHost) {
		h.know(root)
		go func() {
			_, err := source{host: h, root: root.ID()}.SuffixObservations(t.Context(), 2, 10, 2, 12)
			results <- err
		}()
	}
	waiting := func(guests, members int) func() bool {
		return func() bool { return len(s.guests) == guests && len(s.members) == members }
	}
	start := time.Now()
	for range perPeer {
		ask(guest)
	}
	require.Eventually(t, waiting(perPeer, 0), 10*time.Second, time.Millisecond)
	ask(guest)
	require.Error(t, <-results, "one peer has a share")
	for range guestSlots - perPeer {
		ask(other)
	}
	require.Eventually(t, waiting(guestSlots, 0), 10*time.Second, time.Millisecond)
	late := newHost(t)
	ask(late)
	require.Error(t, <-results, "the guests' room is full")
	ask(member)
	require.Eventually(t, waiting(guestSlots, 1), 10*time.Second, time.Millisecond)
	close(hold)
	for range guestSlots + 1 {
		require.NoError(t, <-results)
	}
	require.GreaterOrEqual(t, time.Since(start), guestPause)
	require.Eventually(t, waiting(0, 0), 10*time.Second, time.Millisecond)
	s.mu.Lock()
	defer s.mu.Unlock()
	require.Empty(t, s.busy)
}

func TestSourcesAreAskedInRandomOrder(t *testing.T) {
	asking := newHost(t)
	roots := []peer.ID{"a", "b", "c", "d"}
	first := map[string]bool{}
	for range 200 {
		sources := Sources(asking, roots)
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
