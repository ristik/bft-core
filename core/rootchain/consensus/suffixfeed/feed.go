// Package suffixfeed carries the certified observations of missed rounds between roots (consensus.SuffixSource). A root that started from a
// checkpoint asks the members of the committee it knows at that moment. It verifies what it gets, so it needs no trust in the root it asks.
package suffixfeed

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"slices"
	"strings"
	"sync"
	"time"

	libp2pnetwork "github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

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

	// A peer is served one request at a time. Every root the server knows (the committee, a staged root, one its operator named) has that
	// place to itself, so none can take another's; the answers in memory are at most one of maxResponseBytes for each of them. Any other peer
	// shares guestSlots places, since anyone can take those: a root that was away for long is served there if they are free, and an operator who
	// wants it to be served in any case names it (--checkpoint-witness-peer).
	guestSlots = 2
	// guestRate is how many bytes per second a guest is sent, in pieces of guestPiece, after a pause of guestPause.
	guestRate  = 512 << 10
	guestPiece = 128 << 10
	guestPause = time.Second

	requestDeadline  = 2 * time.Second // from the opened stream to the complete request, which the client sends at once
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
	export  Export
	member  func(peer.ID) bool
	log     *slog.Logger
	refused metric.Int64Counter

	mu     sync.Mutex
	busy   map[peer.ID]bool // the peers being served, true for a guest
	guests int
	logged time.Time
}

// Observability is where the server reports the requests it did not serve.
type Observability interface {
	Logger() *slog.Logger
	Meter(name string, opts ...metric.MeterOption) metric.Meter
}

// NewServer serves export. member names the roots that have a place of their own; it is asked at each request.
func NewServer(export Export, member func(peer.ID) bool, obs Observability) (*Server, error) {
	refused, err := obs.Meter("rootchain").Int64Counter("rootchain.observations.refused_requests",
		metric.WithDescription("Requests of other nodes for the observations of missed rounds that were not served"))
	if err != nil {
		return nil, fmt.Errorf("creating the counter of refused requests: %w", err)
	}
	return &Server{export: export, member: member, log: obs.Logger(), refused: refused, busy: map[peer.ID]bool{}}, nil
}

// Handler is the libp2p stream handler.
func (s *Server) Handler(st libp2pnetwork.Stream) {
	from := st.Conn().RemotePeer()
	member := s.member(from)
	if err := s.serve(from, member, st); err != nil {
		_ = st.Reset()
		s.report(from, member, err)
		return
	}
	_ = st.Close()
}

var (
	errOneAtATime = errors.New("a request of this node is being served already")
	errGuestsFull = errors.New("the places of nodes this root does not know are taken")
)

// report counts a request that was not served, and logs one in ten seconds: the other node decides how many there are.
func (s *Server) report(from peer.ID, member bool, err error) {
	reason := "failed"
	if errors.Is(err, errOneAtATime) || errors.Is(err, errGuestsFull) {
		reason = "busy"
	}
	s.refused.Add(context.Background(), 1, metric.WithAttributes(attribute.String("reason", reason), attribute.Bool("known", member)))
	s.mu.Lock()
	now := time.Now()
	quiet := now.Sub(s.logged) < 10*time.Second
	if !quiet {
		s.logged = now
	}
	s.mu.Unlock()
	if !quiet {
		s.log.Warn("a request for the observations of missed rounds was not served", "peer", from.String(), "known", member, "error", err)
	}
}

func (s *Server) serve(from peer.ID, member bool, st libp2pnetwork.Stream) error {
	release, err := s.admit(from, member)
	if err != nil {
		return err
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
	if !member {
		time.Sleep(guestPause)
	}
	var rsp response
	if inputs, err := s.export(req.FromEpoch, req.FromRound, req.ToEpoch, req.ToRound); err != nil {
		rsp.Reason = reason(err.Error())
	} else if rsp.Inputs, err = inputs.Encode(); err != nil {
		rsp = response{Reason: reason(err.Error())}
	}
	if raw, err = types.Cbor.Marshal(rsp); err != nil {
		return err
	}
	if err := st.SetDeadline(time.Now().Add(exchangeDeadline)); err != nil {
		return err
	}
	if !member {
		return writeFrame(slowWriter{st}, raw)
	}
	return writeFrame(st, raw)
}

// slowWriter writes at guestRate.
type slowWriter struct{ w io.Writer }

func (s slowWriter) Write(p []byte) (n int, err error) {
	for piece := range slices.Chunk(p, guestPiece) {
		m, err := s.w.Write(piece)
		if n += m; err != nil {
			return n, err
		}
		time.Sleep(time.Duration(len(piece)) * time.Second / guestRate)
	}
	return n, nil
}

func (s *Server) admit(from peer.ID, member bool) (release func(), err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, busy := s.busy[from]; busy {
		return nil, errOneAtATime
	}
	if !member {
		if s.guests >= guestSlots {
			return nil, errGuestsFull
		}
		s.guests++
	}
	s.busy[from] = !member
	return func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.busy[from] {
			s.guests--
		}
		delete(s.busy, from)
	}, nil
}

// Host is the part of the node's libp2p host a client uses.
type Host interface {
	CreateStream(context.Context, peer.ID, string) (libp2pnetwork.Stream, error)
	Network() libp2pnetwork.Network
}

// Sources are the given peers as sources, the connected roots first, each group in random order: a root that does not answer is not the first
// one asked every time. committee names those that are roots for certain. The others, as bootstrap peers, count as roots once they are seen
// to speak the protocol; until then they are asked last.
func Sources(host Host, peers, committee []peer.ID) []consensus.SuffixSource {
	ids := slices.Clone(peers)
	rand.Shuffle(len(ids), func(i, j int) { ids[i], ids[j] = ids[j], ids[i] })
	var near, far []consensus.SuffixSource
	for _, id := range ids {
		if s := (source{host: host, root: id, member: slices.Contains(committee, id)}); s.Connected() {
			near = append(near, s)
		} else {
			far = append(far, s)
		}
	}
	return append(near, far...)
}

type source struct {
	host   Host
	root   peer.ID
	member bool
}

func (s source) Name() string { return s.root.String() }

// IsRoot reports whether the peer is a root, as far as this node knows.
func (s source) IsRoot() bool {
	if s.member {
		return true
	}
	spoken, err := s.host.Network().Peerstore().SupportsProtocols(s.root, ProtocolID)
	return err == nil && len(spoken) > 0
}

// Connected reports whether there is a connection to the peer and it is a root.
func (s source) Connected() bool {
	return s.host.Network().Connectedness(s.root) == libp2pnetwork.Connected && s.IsRoot()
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
