// Package suffixfeed carries the certified observations of missed rounds between roots (consensus.SuffixSource). A root that started from a
// checkpoint asks the members of the committee it knows at that moment. It verifies what it gets, so it needs no trust in the root it asks.
package suffixfeed

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"slices"
	"strings"
	"sync"
	"time"

	libp2pnetwork "github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"

	"github.com/unicitynetwork/bft-core/core/rootchain/consensus"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-go-base/types"
)

// ProtocolID is the libp2p protocol a root serves its observations on.
const ProtocolID = "/ab/root-observations/1.0.0"

const (
	maxRequestBytes  = 64
	maxResponseBytes = storage.MaxReplayBytes + 1<<10
	maxReasonBytes   = 200

	// memberSlots and guestSlots are the requests served at once, of the roots the server knows and of any others. A peer has perPeer of
	// them: it can ask again after it gave up a request the server still works on.
	memberSlots, guestSlots, perPeer = 8, 4, 2
	// guestRate is how many bytes per second each guest slot serves, guestPause the least time a guest request takes. A root that has been
	// away for long is in no committee the others know, and is served all the same, but not at the members' expense.
	guestRate  = 2 << 20
	guestPause = 250 * time.Millisecond

	requestDeadline  = 10 * time.Second
	dialDeadline     = 10 * time.Second
	answerDeadline   = 30 * time.Second // until the answer begins
	exchangeDeadline = 2 * time.Minute
	closeDeadline    = 2 * time.Second
)

type request struct {
	_                                      struct{} `cbor:",toarray"`
	FromEpoch, FromRound, ToEpoch, ToRound uint64
}

// response is the encoded storage.ReplayInputs, or the reason there is none.
type response struct {
	_      struct{} `cbor:",toarray"`
	Reason string
	Inputs []byte
}

// Export returns a root's observations of a range (consensus.ConsensusManager.CheckpointObservations).
type Export func(fromEpoch, fromRound, toEpoch, toRound uint64) (storage.ReplayInputs, error)

// Server answers with a root's own observations.
type Server struct {
	export          Export
	member          func(peer.ID) bool
	members, guests chan struct{}

	mu   sync.Mutex
	busy map[peer.ID]int
}

// NewServer serves export. member names the roots that get the members' slots; it is asked at each request.
func NewServer(export Export, member func(peer.ID) bool) *Server {
	return &Server{export: export, member: member, members: make(chan struct{}, memberSlots), guests: make(chan struct{}, guestSlots),
		busy: map[peer.ID]int{}}
}

// Handler is the libp2p stream handler.
func (s *Server) Handler(st libp2pnetwork.Stream) {
	if err := s.serve(st.Conn().RemotePeer(), st); err != nil {
		_ = st.Reset()
		return
	}
	_ = st.Close()
}

func (s *Server) serve(from peer.ID, st libp2pnetwork.Stream) error {
	member := s.member(from)
	release, ok := s.admit(from, member)
	if !ok {
		return errors.New("busy")
	}
	defer release()
	if err := st.SetDeadline(time.Now().Add(requestDeadline)); err != nil {
		return err
	}
	raw, err := readFrame(st, maxRequestBytes)
	if err != nil {
		return err
	}
	var req request
	if err := types.Cbor.Unmarshal(raw, &req); err != nil {
		return err
	}
	start := time.Now()
	var rsp response
	if inputs, err := s.export(req.FromEpoch, req.FromRound, req.ToEpoch, req.ToRound); err != nil {
		rsp.Reason = reason(err.Error())
	} else if rsp.Inputs, err = inputs.Encode(); err != nil {
		rsp = response{Reason: reason(err.Error())}
	}
	if raw, err = types.Cbor.Marshal(rsp); err != nil {
		return err
	}
	if !member { // the pause comes before the answer, so that a peer that gives up early gains nothing
		time.Sleep(time.Until(start.Add(guestPause + time.Duration(len(raw))*time.Second/guestRate)))
	}
	if err := st.SetDeadline(time.Now().Add(exchangeDeadline)); err != nil {
		return err
	}
	return writeFrame(st, raw)
}

func (s *Server) admit(from peer.ID, member bool) (release func(), ok bool) {
	slots := s.guests
	if member {
		slots = s.members
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.busy[from] >= perPeer {
		return nil, false
	}
	select {
	case slots <- struct{}{}:
	default:
		return nil, false
	}
	s.busy[from]++
	return func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.busy[from]--; s.busy[from] == 0 {
			delete(s.busy, from)
		}
		<-slots
	}, true
}

// Host is the part of the node's libp2p host a client uses.
type Host interface {
	CreateStream(context.Context, peer.ID, string) (libp2pnetwork.Stream, error)
	Network() libp2pnetwork.Network
}

// Sources are the given roots as sources, the connected ones first, each group in random order: a root that does not answer is not the first
// one asked every time.
func Sources(host Host, roots []peer.ID) []consensus.SuffixSource {
	ids := slices.Clone(roots)
	rand.Shuffle(len(ids), func(i, j int) { ids[i], ids[j] = ids[j], ids[i] })
	var near, far []consensus.SuffixSource
	for _, id := range ids {
		if s := (source{host: host, root: id}); s.Connected() {
			near = append(near, s)
		} else {
			far = append(far, s)
		}
	}
	return append(near, far...)
}

type source struct {
	host Host
	root peer.ID
}

func (s source) Name() string { return s.root.String() }

func (s source) Connected() bool {
	return s.host.Network().Connectedness(s.root) == libp2pnetwork.Connected
}

// SuffixObservations implements consensus.SuffixSource.
func (s source) SuffixObservations(ctx context.Context, fromEpoch, fromRound, toEpoch, toRound uint64) (storage.ReplayInputs, error) {
	var none storage.ReplayInputs
	ctx, cancel := context.WithTimeout(ctx, exchangeDeadline)
	defer cancel()
	dialCtx, dialed := context.WithTimeout(ctx, dialDeadline)
	st, err := s.host.CreateStream(dialCtx, s.root, ProtocolID)
	dialed()
	if err != nil {
		return none, fmt.Errorf("%w: %w", consensus.ErrSuffixSourceUnreachable, err)
	}
	defer func() { _ = st.Reset() }() // of no effect once the exchange is over
	defer context.AfterFunc(ctx, func() { _ = st.Reset() })()
	raw, err := types.Cbor.Marshal(request{FromEpoch: fromEpoch, FromRound: fromRound, ToEpoch: toEpoch, ToRound: toRound})
	if err != nil {
		return none, err
	}
	if err := st.SetDeadline(time.Now().Add(answerDeadline)); err != nil {
		return none, err
	}
	if err := writeFrame(st, raw); err != nil {
		return none, err
	}
	raw, err = readFrame(st, maxResponseBytes)
	if err != nil {
		return none, fmt.Errorf("reading the observations: %w", err)
	}
	// the server frees this request's slot before it closes the stream: without the wait the next request could be one too many
	_ = st.SetReadDeadline(time.Now().Add(closeDeadline))
	_, _ = st.Read(make([]byte, 1))
	var rsp response
	if err := types.Cbor.Unmarshal(raw, &rsp); err != nil {
		return none, fmt.Errorf("decoding the answer: %w", err)
	}
	if rsp.Reason != "" {
		return none, fmt.Errorf("the root answers: %s", reason(rsp.Reason))
	}
	inputs, err := storage.DecodeReplayInputs(rsp.Inputs)
	if err != nil {
		return none, err
	}
	if n := inputs.Unproven(); n > 0 {
		return none, fmt.Errorf("%w: %d of %d observations in the range carry no shard certificate", storage.ErrObservationUnproven, n, len(inputs.Inputs))
	}
	return inputs, nil
}

// reason is an error text for another root's log and status: short and without control characters.
func reason(text string) string {
	text = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(text, "?"))
	if len(text) > maxReasonBytes {
		text = strings.ToValidUTF8(text[:maxReasonBytes], "") + "..."
	}
	if text == "" {
		return "unknown"
	}
	return text
}

func writeFrame(w io.Writer, body []byte) error {
	_, err := w.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(body))), body...)) /* #nosec G115 at most maxResponseBytes */
	return err
}

// readFrame reads a frame of at most limit bytes. The deadline set by the caller is for the frame's beginning, and is moved on for the rest.
func readFrame(st libp2pnetwork.Stream, limit uint32) ([]byte, error) {
	var prefix [4]byte
	if _, err := io.ReadFull(st, prefix[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(prefix[:])
	if n == 0 || n > limit {
		return nil, fmt.Errorf("a frame of %d bytes, the limit is %d", n, limit)
	}
	if n > maxRequestBytes {
		if err := st.SetReadDeadline(time.Now().Add(exchangeDeadline)); err != nil {
			return nil, err
		}
	}
	// grows as the bytes arrive: the length alone costs nothing
	body, err := io.ReadAll(io.LimitReader(st, int64(n)))
	if err == nil && len(body) < int(n) {
		err = io.ErrUnexpectedEOF
	}
	return body, err
}
