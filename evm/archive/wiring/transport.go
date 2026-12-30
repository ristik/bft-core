package archivewiring

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"time"

	"github.com/ethereum/go-ethereum/common"
	gethtypes "github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/rlp"
	libp2pnetwork "github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/unicitynetwork/bft-core/core/archive"
	"github.com/unicitynetwork/bft-core/core/shardnode"
)

const ProtocolArchive = "/unicity/certified-archive/1.0.0"
const transferChunk = 64 << 10
const resetFrameMarker = byte(0xff)
const maxArchiveFrameBytes = archive.MaxBundleBytes + archive.MaxRequestBytes + 8

var ErrTransport = errors.New("archive wiring: replica transport failed")
var ErrReplica = errors.New("archive wiring: replica refused or changed record")
var ErrPeerNotAllowed = errors.New("archive wiring: archive peer is not allowed")
var ErrArchiveReadOnly = errors.New("archive wiring: outbound publication requires an installed validator seat")
var ErrPeerLimit = errors.New("archive wiring: archive peer stream limit reached")
var ErrPendingLimit = errors.New("archive wiring: global archive stream limit reached")
var ErrVerifier = errors.New("archive wiring: archive request verifier failed")
var ErrHandler = errors.New("archive wiring: archive request handler failed")

type StreamResetError struct {
	Peer      peer.ID
	Operation string
	Reason    error
}

func (e *StreamResetError) Error() string {
	return fmt.Sprintf("archive stream reset by %s during %s: %v", e.Peer, e.Operation, e.Reason)
}

func (e *StreamResetError) Unwrap() error { return e.Reason }

type Limits struct {
	Deadline time.Duration
	Pending  int
	PerPeer  int
}

func DefaultLimits() Limits { return Limits{Deadline: 20 * time.Second, Pending: 4, PerPeer: 4} }

func (l Limits) valid() bool {
	return l.Deadline > 0 && l.Pending > 0 && l.Pending <= 64 && l.PerPeer > 0 && l.PerPeer <= l.Pending
}

// Verifier authenticates the record against local configured trust and the
// certified association before a replica stores any remote bytes.
type Verifier func(context.Context, archive.Request, *archive.Record) error
type BundleVerifier func(context.Context, archive.BundleRequest, []byte) error

type Server struct {
	store        *archive.Store
	ctx          context.Context
	subject      archive.Context
	want         []byte
	verify       Verifier
	bundleVerify BundleVerifier
	log          *slog.Logger
	limits       Limits
	allowed      map[peer.ID]struct{}
	authorize    func(peer.ID) bool
	// readOnly admits peers for read operations only (a staged joiner catching up): never for publication, which needs authorize
	readOnly func(peer.ID) bool
	mu       sync.Mutex
	pending  int
	byPeer   map[peer.ID]int
	resets   resetLog
	// defaultDigest names the representation of a block the default read (op 2) serves when this node adopted another valid representation of it (bft-core#876); the block's
	// own record otherwise.
	defaultDigest func(archive.Request) ([32]byte, bool)
	// serves, when set, can withhold a stored record from every read (BaseServing): it is then answered as unavailable.
	serves func(archive.Request, *archive.Record) bool
	// public, when set, admits read-only operations from peers this node does not authorize (non-active followers), under their own
	// budget: they never use the validators' slots and never write.
	public        *Limits
	publicPending int
	publicByPeer  map[peer.ID]int
	// publicBudget bounds the public reads' sustained work and bytes (PublicBudget); installed with the public reads.
	publicBudget *publicBudget
	// chainBytes is the chain read's soft byte bound; zero is chainResponseBytes (tests lower it).
	chainBytes int
}

// SetPublicReads admits reads (get, get-exact, get-latest, bundle-get) from any peer, bounded by limits.Pending concurrent public
// streams and limits.PerPeer per peer, separate from the authorized validators' budget. Writes stay authorized-only. Call before Register.
func (s *Server) SetPublicReads(limits Limits) error {
	if !limits.valid() {
		return archive.ErrInvalid
	}
	s.public, s.publicByPeer = &limits, map[peer.ID]int{}
	s.publicBudget = newPublicBudget(DefaultPublicBudget(), time.Now)
	return nil
}

// SetPublicBudget replaces the public reads' work and byte budget (DefaultPublicBudget). Call after SetPublicReads, before Register.
func (s *Server) SetPublicBudget(b PublicBudget) error {
	if s.public == nil || !b.valid(s.public.Pending) {
		return ErrPublicBudget
	}
	s.publicBudget = newPublicBudget(b, time.Now)
	return nil
}

func (s *Server) authorized(id peer.ID) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.authorize != nil {
		return s.authorize(id)
	}
	_, ok := s.allowed[id]
	return ok
}

// readOperation reports whether op only reads the store.
func readOperation(op byte) bool { return op == 2 || op == 3 || op == 4 || op == 6 || op == opChain }

// opChain is the chain read (bft-core#1066): [7][count u16][stop 32][request]. The replica answers the default read (op 2) of the requested
// block, then of its parent, its parent's parent and so on, in one response: [n u8] then n times [len u32][encoded response]. It stops after
// count records (at most MaxChainRecords), before the block named stop (the caller's anchor), at the first block it does not hold, and once
// another record would take the response past chainResponseBytes; the first record is always sent. The answer is a locator like every
// read: the caller asks for each record under the hash its child's header names and authenticates each one.
const opChain = 7

// MaxChainRecords bounds one chain read. A catch-up walk that took one exchange per block was round-trip bound: at 50 ms RTT, with stream
// set-up, a few blocks a second (bft-core#1066). One exchange per MaxChainRecords blocks keeps it bandwidth bound.
const MaxChainRecords = 64

// chainResponseBytes is the soft byte bound of a chain answer: records are added while the answer stays under it. One record alone may be
// larger (up to the frame bound, as for a single read), so a chain read is never more than one frame and never more than one read's worth
// of bytes beyond this.
const chainResponseBytes = 8 << 20

func (s *Server) reservePublic(id peer.ID) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.publicPending >= s.public.Pending {
		return ErrPendingLimit
	}
	if s.publicByPeer[id] >= s.public.PerPeer {
		return ErrPeerLimit
	}
	s.publicPending++
	s.publicByPeer[id]++
	return nil
}

func (s *Server) leavePublic(id peer.ID) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.publicPending--
	if s.publicByPeer[id]--; s.publicByPeer[id] <= 0 {
		delete(s.publicByPeer, id)
	}
}

// handlePublic serves one read of a peer this node does not authorize.
func (s *Server) handlePublic(stream libp2pnetwork.Stream, id peer.ID) {
	if err := s.reservePublic(id); err != nil {
		s.rejectNamed(stream, id, err)
		return
	}
	defer s.leavePublic(id)
	if !s.publicBudget.begin(id) {
		s.rejectNamed(stream, id, ErrPendingLimit) // the budget table is full of depleted or busy peers: a busy replica, for now
		return
	}
	defer s.publicBudget.end(id)
	// the socket deadline is the public budget's (a peer withholding its request blocks in readFrame, which no context interrupts)
	_ = stream.SetDeadline(time.Now().Add(s.public.Deadline))
	ctx, cancel := context.WithTimeout(s.ctx, s.public.Deadline)
	defer cancel()
	frame, err := readFrame(stream, archive.MaxRequestBytes+64)
	if err != nil || len(frame) == 0 {
		if err == nil {
			err = archive.ErrInvalid
		}
		s.reject(stream, id, "unknown", fmt.Errorf("%w: %w: %w", ErrHandler, errFrameRead, err), false)
		return
	}
	operation := archiveOperation(frame[0])
	if !readOperation(frame[0]) {
		s.reject(stream, id, operation, ErrPeerNotAllowed, true)
		return
	}
	if err := s.serveFrame(ctx, stream, frame, &readMeter{budget: s.publicBudget, id: id}); err != nil {
		s.reject(stream, id, operation, typedHandlerError(err), true)
	}
}

// SetDefaultRepresentation routes the default read through the journal's archive selection. Call before Register.
func (s *Server) SetDefaultRepresentation(f func(archive.Request) ([32]byte, bool)) {
	s.defaultDigest = f
}

// SetServes installs the rule that can withhold a stored record (BaseServing). Call before Register.
func (s *Server) SetServes(f func(archive.Request, *archive.Record) bool) { s.serves = f }

func (s *Server) withheld(q archive.Request, rec *archive.Record) bool {
	return s.serves != nil && !s.serves(q, rec)
}

func (s *Server) SetBundleVerifier(v BundleVerifier) { s.bundleVerify = v }

func (s *Server) SetLogger(log *slog.Logger) { s.log = log }

// SetReadOnlyAuthorizer admits the peers the predicate names for read operations only: they may fetch, never publish (a staged successor's
// joiner catches up from the archive but cannot make this node store anything). Call before Register.
func (s *Server) SetReadOnlyAuthorizer(allowed func(peer.ID) bool) { s.readOnly = allowed }

func (s *Server) readAuthorized(id peer.ID) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.readOnly != nil && s.readOnly(id)
}

// SetPeerAuthorizer makes the server authorize peers through the given predicate instead of the static set it was built with: the
// validators of the ACTIVE assignment, which changes at every rotation. Call before Register.
func (s *Server) SetPeerAuthorizer(allowed func(peer.ID) bool) { s.authorize = allowed }

func NewServer(store *archive.Store, contextValue archive.Context, verify Verifier, allowed []peer.ID, limits Limits) (*Server, error) {
	if store == nil || verify == nil || !limits.valid() || len(allowed) == 0 {
		return nil, archive.ErrInvalid
	}
	var probe archive.Request
	probe.Context = contextValue
	probe.BlockHash[0] = 1
	want, err := archive.EncodeRequest(probe)
	if err != nil {
		return nil, err
	}
	peers := make(map[peer.ID]struct{}, len(allowed))
	for _, id := range allowed {
		if id == "" {
			return nil, archive.ErrInvalid
		}
		peers[id] = struct{}{}
	}
	return &Server{store: store, subject: contextValue, want: want[:len(want)-32], verify: verify, limits: limits, allowed: peers, byPeer: make(map[peer.ID]int), log: slog.Default()}, nil
}

func (s *Server) Register(ctx context.Context, host shardnode.EvidenceHost) {
	s.ctx = ctx
	host.RegisterProtocolHandler(ProtocolArchive, s.handle)
}

func (s *Server) reservePending(id peer.ID) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.authorize != nil {
		if !s.authorize(id) && !(s.readOnly != nil && s.readOnly(id)) {
			return ErrPeerNotAllowed
		}
	} else if _, ok := s.allowed[id]; !ok {
		return ErrPeerNotAllowed
	}
	if s.pending >= s.limits.Pending {
		return ErrPendingLimit
	}
	s.pending++
	return nil
}

// reservePeer follows reservePending. Holding the global slot while checking
// the peer limit keeps the number of untrusted request frames bounded even
// before the operation byte has been inspected.
func (s *Server) reservePeer(id peer.ID) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.byPeer[id] >= s.limits.PerPeer {
		s.pending--
		return ErrPeerLimit
	}
	s.byPeer[id]++
	return nil
}

func (s *Server) releasePending() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pending--
}

func (s *Server) leave(id peer.ID) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pending--
	s.byPeer[id]--
	if s.byPeer[id] == 0 {
		delete(s.byPeer, id)
	}
}

func (s *Server) handle(stream libp2pnetwork.Stream) {
	defer stream.Close()
	id := stream.Conn().RemotePeer()
	_ = stream.SetDeadline(time.Now().Add(s.limits.Deadline))
	if s.public != nil && !s.authorized(id) && !s.readAuthorized(id) {
		s.handlePublic(stream, id)
		return
	}
	if err := s.reservePending(id); err != nil {
		if errors.Is(err, ErrPeerNotAllowed) {
			// A peer this node does not (yet) authorize is told so, by name, without reading its request: a joiner that reached
			// a retained validator before the validator installed the assignment step that admits it can then retry exactly this
			// refusal (shardnode.ErrHandoffPeerNotReady) instead of seeing a bare reset. Only the fixed two-byte reset frame is
			// written, and the stream is closed, not reset, so the frame is delivered.
			s.rejectNamed(stream, id, err)
			return
		}
		if errors.Is(err, ErrPendingLimit) {
			// The peer is authorized and this replica is busy. It is told so by name, like the refusal above and for the same
			// reason: a bare reset reaches the client as a transport failure it cannot tell from a broken connection, and it then
			// backs off as for one. Named, the caller can wait briefly for a slot (ArchiveRestore's FetchRetry.Busy).
			s.rejectNamed(stream, id, err)
			return
		}
		s.reject(stream, id, "unknown", err, false)
		return
	}
	reserved := true
	defer func() {
		if reserved {
			s.releasePending()
		}
	}()
	ctx, cancel := context.WithTimeout(s.ctx, s.limits.Deadline)
	defer cancel()
	frame, err := readFrame(stream, maxArchiveFrameBytes)
	if err != nil || len(frame) == 0 {
		if err == nil {
			err = archive.ErrInvalid
		}
		s.reject(stream, id, "unknown", fmt.Errorf("%w: %w: %w", ErrHandler, errFrameRead, err), false)
		return
	}
	operation := archiveOperation(frame[0])
	if !readOperation(frame[0]) && !s.authorized(id) {
		// a read-only peer (a staged joiner) may not publish: refused before anything is verified or stored
		reserved = true
		s.reject(stream, id, operation, fmt.Errorf("%w: a read-only peer may not publish", ErrPeerNotAllowed), true)
		return
	}
	if err := s.reservePeer(id); err != nil {
		reserved = false // reservePeer releases the global reservation on refusal.
		s.reject(stream, id, operation, err, true)
		return
	}
	reserved = false
	defer s.leave(id)
	if err := s.serveFrame(ctx, stream, frame, nil); err != nil {
		err = typedHandlerError(err)
		s.reject(stream, id, operation, err, true)
	}
}

func (s *Server) reject(stream libp2pnetwork.Stream, id peer.ID, operation string, err error, requestConsumed bool) {
	s.logReset(id, operation, err)
	if requestConsumed {
		if writeFrame(stream, resetFrame(err)) == nil {
			return
		}
	}
	_ = stream.Reset()
}

// rejectNamed is reject for a peer refused before its request is read: it logs like reject, writes the typed reset frame and leaves the
// close to the caller's deferred stream.Close, which delivers the frame (a Reset would discard it).
func (s *Server) rejectNamed(stream libp2pnetwork.Stream, id peer.ID, err error) {
	s.logReset(id, "unknown", err)
	if writeFrame(stream, resetFrame(err)) != nil {
		_ = stream.Reset()
	}
}

// Serve handles one exchange. The frame cap is checked before allocation or
// archive decoding, and reads and writes are split into bounded byte slices.
func (s *Server) Serve(ctx context.Context, rw io.ReadWriter) error {
	frame, err := readFrame(rw, maxArchiveFrameBytes)
	if err != nil || len(frame) < 2 {
		return fmt.Errorf("%w: %w", ErrHandler, ErrTransport)
	}
	return s.serveFrame(ctx, rw, frame, nil)
}

// errBudget refuses a public read whose peer's (or all public readers') budget is spent: it reaches the reader as the per-peer limit, which
// exchange retries after a backoff.
var errBudget = fmt.Errorf("%w: public read budget spent", ErrPeerLimit)

// serveFrame serves one request. meter charges a public reader's reads (nil for an authorized peer): one work token before each record read,
// then the bytes read.
func (s *Server) serveFrame(ctx context.Context, rw io.ReadWriter, frame []byte, meter *readMeter) error {
	if len(frame) < 2 {
		return fmt.Errorf("%w: %w", ErrHandler, archive.ErrInvalid)
	}
	op := frame[0]
	if op == 4 || op == 5 {
		return typedHandlerError(s.serveBundle(ctx, rw, op, frame[1:], meter))
	}
	if op == opChain {
		return typedHandlerError(s.serveChain(ctx, rw, frame[1:], meter))
	}
	if op == 3 {
		query, err := archive.DecodeRoundRequest(frame[1:])
		if err != nil || !sameArchiveContext(query.Context, s.subject) {
			return fmt.Errorf("%w: %w", ErrHandler, archive.ErrInvalid)
		}
		if !meter.take() {
			return errBudget
		}
		found, record, err := s.store.GetLatest(query)
		if record != nil {
			meter.charge(recordBytes(record))
		}
		if err != nil || s.withheld(found, record) {
			return writeFrame(rw, []byte{byte(archive.Unavailable)})
		}
		encoded, err := archive.EncodeResponse(archive.Response{Request: found, Outcome: archive.OK, Record: record})
		if err != nil {
			return err
		}
		return typedHandlerError(writeFrame(rw, append([]byte{byte(archive.OK)}, encoded...)))
	}
	if op == 6 {
		// exact-digest read: [6][32-byte manifest digest][request]. The digest is a locator, never a verdict: the store recomputes it from what it returns, and the caller does again.
		if len(frame) < 1+32+2 {
			return fmt.Errorf("%w: %w", ErrHandler, archive.ErrInvalid)
		}
		var digest [32]byte
		copy(digest[:], frame[1:33])
		eq, err := archive.DecodeRequest(frame[33:])
		if err != nil {
			return fmt.Errorf("%w: %w", ErrHandler, err)
		}
		eqb, _ := archive.EncodeRequest(eq)
		if !bytes.Equal(eqb[:len(eqb)-32], s.want) {
			encoded, err := archive.EncodeResponse(archive.Response{Request: eq, Outcome: archive.Invalid})
			if err != nil {
				return err
			}
			return typedHandlerError(writeFrame(rw, encoded))
		}
		if !meter.take() {
			return errBudget
		}
		answer := archive.Response{Request: eq, Outcome: archive.Unavailable}
		if rec, err := s.store.GetExact(eq, digest); err == nil && !s.withheld(eq, rec) {
			answer = archive.Response{Request: eq, Outcome: archive.OK, Record: rec}
		}
		encoded, err := archive.EncodeResponse(answer)
		if err != nil {
			return err
		}
		meter.charge(len(encoded))
		return typedHandlerError(writeFrame(rw, encoded))
	}
	var q archive.Request
	var rec *archive.Record
	var err error
	switch op {
	case 1:
		decoded, e := archive.DecodeResponse(frame[1:])
		if e != nil || decoded.Outcome != archive.OK {
			return fmt.Errorf("%w: %w", ErrHandler, archive.ErrInvalid)
		}
		q, rec = decoded.Request, decoded.Record
	case 2:
		q, err = archive.DecodeRequest(frame[1:])
		if err != nil {
			return fmt.Errorf("%w: %w", ErrHandler, err)
		}
	default:
		return fmt.Errorf("%w: %w", ErrHandler, archive.ErrInvalid)
	}
	qb, _ := archive.EncodeRequest(q)
	if !bytes.Equal(qb[:len(qb)-32], s.want) {
		if op == 2 {
			encoded, err := archive.EncodeResponse(archive.Response{Request: q, Outcome: archive.Invalid})
			if err != nil {
				return err
			}
			return typedHandlerError(writeFrame(rw, encoded))
		}
		return fmt.Errorf("%w: %w", ErrHandler, archive.ErrInvalid)
	}
	if op == 1 {
		if err := s.verify(ctx, q, rec); err != nil {
			return fmt.Errorf("%w: %w: %w", ErrVerifier, ErrReplica, err)
		}
		// a verified representation other than the one held is stored next to it, never in its place (bft-core#876, #1030)
		if err := putExact(s.store, q, rec); err != nil {
			return fmt.Errorf("%w: %w", ErrHandler, err)
		}
		return typedHandlerError(writeFrame(rw, []byte{1}))
	}
	if !meter.take() {
		return errBudget
	}
	encoded, err := archive.EncodeResponse(s.serveDefault(q))
	if err != nil {
		return err
	}
	meter.charge(len(encoded))
	return typedHandlerError(writeFrame(rw, encoded))
}

// recordBytes is the size of a record's fields: what reading it cost.
func recordBytes(rec *archive.Record) int {
	n := len(rec.Header) + len(rec.Body) + len(rec.CanonicalRootInput) + len(rec.OriginalUC) + len(rec.OriginalTR) + len(rec.ResultingUC) +
		len(rec.ResultingTR) + len(rec.Companion) + len(rec.ParentAccounting)
	for k, v := range rec.Extensions {
		n += len(k) + len(v)
	}
	return n
}

// serveDefault is the default read (op 2) of a request in this replica's subject: one store read, of the representation the journal selected
// for the block when it selected one, else of the block's own record.
func (s *Server) serveDefault(q archive.Request) archive.Response {
	if s.defaultDigest != nil {
		if digest, selected := s.defaultDigest(q); selected {
			answer := archive.Response{Request: q, Outcome: archive.Unavailable}
			if rec, err := s.store.GetExact(q, digest); err == nil && !s.withheld(q, rec) {
				answer = archive.Response{Request: q, Outcome: archive.OK, Record: rec}
			}
			return answer
		}
	}
	answer := s.store.Serve(q)
	if answer.Outcome == archive.OK && s.withheld(q, answer.Record) {
		return archive.Response{Request: q, Outcome: archive.Unavailable}
	}
	return answer
}

// serveChain answers a chain read (opChain). A request outside this replica's subject is answered Invalid, as op 2 does.
// A public reader's chain read takes one work token before each record read and is charged every record it read, including one dropped at
// the byte bound; when its budget runs out the records read so far are the answer.
func (s *Server) serveChain(ctx context.Context, rw io.ReadWriter, payload []byte, meter *readMeter) error {
	if len(payload) < 2+32+2 {
		return fmt.Errorf("%w: %w", ErrHandler, archive.ErrInvalid)
	}
	count := int(binary.BigEndian.Uint16(payload[:2]))
	var stop [32]byte
	copy(stop[:], payload[2:34])
	q, err := archive.DecodeRequest(payload[34:])
	if err != nil || count < 1 || count > MaxChainRecords {
		return fmt.Errorf("%w: %w", ErrHandler, archive.ErrInvalid)
	}
	qb, _ := archive.EncodeRequest(q)
	if !bytes.Equal(qb[:len(qb)-32], s.want) {
		encoded, err := archive.EncodeResponse(archive.Response{Request: q, Outcome: archive.Invalid})
		if err != nil {
			return err
		}
		return writeFrame(rw, chainAnswer([][]byte{encoded}))
	}
	var answers [][]byte
	size, bound := 1, s.chainBytes
	if bound <= 0 {
		bound = chainResponseBytes
	}
	for len(answers) < count && ctx.Err() == nil {
		if !meter.take() {
			if len(answers) == 0 {
				return errBudget
			}
			break // a usable prefix: the reader asks again, at the budget's rate
		}
		answer := s.serveDefault(q)
		if answer.Outcome != archive.OK && len(answers) > 0 {
			break // the chain this replica holds ends here: the caller asks again (elsewhere) from this block
		}
		encoded, err := archive.EncodeResponse(answer)
		if err != nil {
			return err
		}
		meter.charge(len(encoded))
		if len(answers) > 0 && size+4+len(encoded) > bound {
			break
		}
		answers, size = append(answers, encoded), size+4+len(encoded)
		if answer.Outcome != archive.OK {
			break
		}
		var header gethtypes.Header
		if rlp.DecodeBytes(answer.Record.Header, &header) != nil || header.ParentHash == (common.Hash{}) || [32]byte(header.ParentHash) == stop {
			break
		}
		q.BlockHash = header.ParentHash
	}
	if len(answers) == 0 {
		return fmt.Errorf("%w: %w", ErrHandler, ctx.Err())
	}
	return writeFrame(rw, chainAnswer(answers))
}

func chainAnswer(answers [][]byte) []byte {
	size := 1
	for _, a := range answers {
		size += 4 + len(a)
	}
	out := make([]byte, 1, size)
	out[0] = byte(len(answers))
	for _, a := range answers {
		out = binary.BigEndian.AppendUint32(out, uint32(len(a)))
		out = append(out, a...)
	}
	return out
}

func (s *Server) serveBundle(ctx context.Context, rw io.ReadWriter, op byte, payload []byte, meter *readMeter) error {
	if op == 4 {
		q, err := archive.DecodeBundleRequest(payload)
		if err != nil || !sameArchiveContext(q.Context, s.subject) {
			return fmt.Errorf("%w: %w", ErrHandler, archive.ErrInvalid)
		}
		if !meter.take() {
			return errBudget
		}
		raw, err := s.store.GetBundle(q)
		meter.charge(len(raw))
		if errors.Is(err, archive.ErrUnavailable) {
			return writeFrame(rw, []byte{0})
		}
		if err != nil {
			return fmt.Errorf("%w: %w", ErrHandler, err)
		}
		return typedHandlerError(writeFrame(rw, append([]byte{1}, raw...)))
	}
	if len(payload) < 2 {
		return fmt.Errorf("%w: %w", ErrHandler, archive.ErrInvalid)
	}
	n := int(binary.BigEndian.Uint16(payload[:2]))
	if n == 0 || n > archive.MaxRequestBytes || len(payload) <= 2+n || len(payload)-2-n > archive.MaxBundleBytes {
		return fmt.Errorf("%w: %w", ErrHandler, archive.ErrInvalid)
	}
	q, err := archive.DecodeBundleRequest(payload[2 : 2+n])
	if err != nil || !sameArchiveContext(q.Context, s.subject) || s.bundleVerify == nil {
		return fmt.Errorf("%w: %w", ErrHandler, archive.ErrInvalid)
	}
	raw := payload[2+n:]
	if err := s.bundleVerify(ctx, q, raw); err != nil {
		return fmt.Errorf("%w: %w: %w", ErrVerifier, ErrReplica, err)
	}
	if _, err := RetainBundle(ctx, s.store, q, raw, s.bundleVerify, s.log); err != nil {
		return fmt.Errorf("%w: %w", ErrHandler, err)
	}
	return typedHandlerError(writeFrame(rw, []byte{1}))
}

func typedHandlerError(err error) error {
	if err == nil || errors.Is(err, ErrHandler) || errors.Is(err, ErrVerifier) {
		return err
	}
	return fmt.Errorf("%w: %w", ErrHandler, err)
}

func archiveOperation(op byte) string {
	switch op {
	case 1:
		return "put"
	case 2:
		return "get"
	case 3:
		return "get-latest"
	case 4:
		return "bundle-get"
	case 5:
		return "bundle-put"
	case 6:
		return "get-exact"
	case opChain:
		return "get-chain"
	default:
		return "unknown"
	}
}

func resetReasonName(err error) string {
	switch {
	case errors.Is(err, ErrPeerNotAllowed):
		return "not_allowed"
	case errors.Is(err, ErrPeerLimit):
		return "per_peer_limit"
	case errors.Is(err, ErrPendingLimit):
		return "pending_limit"
	case errors.Is(err, archive.ErrBundleConflict):
		return "bundle_conflict"
	case errors.Is(err, ErrVerifier):
		return "verifier_error"
	case errors.Is(err, archive.ErrInvalid):
		return "invalid_request"
	case errors.Is(err, errFrameRead):
		return "read_error"
	default:
		return "handler_error"
	}
}

func resetFrame(err error) []byte {
	code := byte(5) // handler error
	switch {
	case errors.Is(err, ErrPeerNotAllowed):
		code = 1
	case errors.Is(err, ErrPeerLimit):
		code = 2
	case errors.Is(err, ErrPendingLimit):
		code = 3
	case errors.Is(err, archive.ErrBundleConflict):
		code = 6 // checked before the generic handler code: it is the same failure class, with the semantic sentinel kept
	case errors.Is(err, ErrVerifier):
		code = 4
	case errors.Is(err, ErrHandler):
		code = 5
	}
	return []byte{resetFrameMarker, code}
}

func decodeResetFrame(frame []byte, id peer.ID, payload []byte) error {
	if len(frame) == 0 || frame[0] != resetFrameMarker {
		return nil
	}
	if len(frame) != 2 {
		return ErrReplica
	}
	var reason error
	switch frame[1] {
	case 1:
		reason = ErrPeerNotAllowed
	case 2:
		reason = ErrPeerLimit
	case 3:
		reason = ErrPendingLimit
	case 4:
		reason = ErrVerifier
	case 5:
		reason = ErrHandler
	case 6:
		// Still a handler failure (existing callers match ErrHandler), and the semantic sentinel survives the wire.
		reason = fmt.Errorf("%w: %w", ErrHandler, archive.ErrBundleConflict)
	default:
		return ErrReplica
	}
	operation := "unknown"
	if len(payload) > 0 {
		operation = archiveOperation(payload[0])
	}
	return &StreamResetError{Peer: id, Operation: operation, Reason: reason}
}

func FetchBundle(ctx context.Context, host shardnode.EvidenceHost, id peer.ID, q archive.BundleRequest, limits Limits) ([]byte, error) {
	if host == nil || id == "" || !limits.valid() {
		return nil, archive.ErrInvalid
	}
	request, err := archive.EncodeBundleRequest(q)
	if err != nil {
		return nil, err
	}
	answer, err := exchange(ctx, host, id, append([]byte{4}, request...), limits)
	if err != nil {
		return nil, err
	}
	if len(answer) == 1 && answer[0] == 0 {
		return nil, archive.ErrUnavailable
	}
	if len(answer) < 2 || answer[0] != 1 || len(answer)-1 > archive.MaxBundleBytes {
		return nil, ErrReplica
	}
	return answer[1:], nil
}

// PutBundleAndReadBack stores the bundle on the replica and reads it back. The replica may keep a different valid copy of the same handoff
// (it retains the first it was given), so the read-back must be the same bytes or, when verify is set, the same handoff under verification.
func PutBundleAndReadBack(ctx context.Context, host shardnode.EvidenceHost, id peer.ID, q archive.BundleRequest, raw []byte, limits Limits, verify BundleVerifier) error {
	if len(raw) == 0 || len(raw) > archive.MaxBundleBytes {
		return archive.ErrInvalid
	}
	request, err := archive.EncodeBundleRequest(q)
	if err != nil || len(request) > 65535 {
		return archive.ErrInvalid
	}
	var n [2]byte
	binary.BigEndian.PutUint16(n[:], uint16(len(request)))
	payload := append([]byte{5, n[0], n[1]}, request...)
	payload = append(payload, raw...)
	answer, err := exchange(ctx, host, id, payload, limits)
	if err != nil {
		return err
	}
	if !bytes.Equal(answer, []byte{1}) {
		return ErrReplica
	}
	got, err := FetchBundle(ctx, host, id, q, limits)
	if err != nil {
		return ErrReplica
	}
	if !readBackMatches(ctx, q, verify, got, raw) {
		return ErrReplica
	}
	return nil
}

// readBackMatches: the replica holds the same bytes, or (when it can be verified) the same handoff.
func readBackMatches(ctx context.Context, q archive.BundleRequest, verify BundleVerifier, got, raw []byte) bool {
	if bytes.Equal(got, raw) {
		return true
	}
	if verify == nil {
		return false
	}
	same, err := SameBundle(ctx, q, verify, got, raw)
	return err == nil && same
}

// PutAndReadBack verifies the exact manifest digest from a separately fetched
// complete copy. Transport success alone is never a durable acknowledgement.
func PutAndReadBack(ctx context.Context, host shardnode.EvidenceHost, id peer.ID, q archive.Request, rec *archive.Record, limits Limits) error {
	if host == nil || id == "" || !limits.valid() {
		return archive.ErrInvalid
	}
	want, err := archive.ManifestDigest(q, rec)
	if err != nil {
		return err
	}
	encoded, err := archive.EncodeResponse(archive.Response{Request: q, Outcome: archive.OK, Record: rec})
	if err != nil {
		return err
	}
	answer, err := exchange(ctx, host, id, append([]byte{1}, encoded...), limits)
	if err != nil {
		return err
	}
	if !bytes.Equal(answer, []byte{1}) {
		return ErrReplica
	}
	// the read-back asks for the EXACT manifest that was put: with another representation selected on the replica, the default read would answer with that one
	readBack, err := FetchExact(ctx, host, id, q, want, limits)
	if err != nil {
		return ErrReplica
	}
	got, err := archive.ManifestDigest(q, readBack)
	if err != nil || got != want {
		return ErrReplica
	}
	return nil
}

// FetchExact reads, from one configured replica, the stored representation of a block whose manifest digest is the given one (bft-core#876). The digest only locates the object:
// the answer's own digest is recomputed and compared, and authentication is the caller's responsibility.
func FetchExact(ctx context.Context, host shardnode.EvidenceHost, id peer.ID, q archive.Request, digest [32]byte, limits Limits) (*archive.Record, error) {
	if host == nil || id == "" || !limits.valid() {
		return nil, archive.ErrInvalid
	}
	raw, err := archive.EncodeRequest(q)
	if err != nil {
		return nil, err
	}
	answer, err := exchange(ctx, host, id, append(append([]byte{6}, digest[:]...), raw...), limits)
	if err != nil {
		return nil, err
	}
	response, err := archive.DecodeFor(q, answer)
	if err != nil || response.Outcome != archive.OK || response.Record == nil {
		return nil, ErrReplica
	}
	got, err := archive.ManifestDigest(q, response.Record)
	if err != nil || got != digest {
		return nil, ErrReplica
	}
	return response.Record, nil
}

// ChainRecord is one record of a chain read, under the request it was asked for.
type ChainRecord struct {
	Request archive.Request
	Record  *archive.Record
}

// FetchChain reads, from one replica, the block q names and up to max-1 of its ancestors in one exchange (opChain), stopping before the
// block stop names. Record i+1 is accepted only as the answer to the request for the parent hash record i's header names, so the answer is
// a hash-linked chain under the caller's own requests; nothing in it is authenticated (the caller verifies every record). A replica that
// cannot serve q answers archive.ErrUnavailable, as Fetch does; one without the chain read refuses it (the caller falls back to Fetch).
func FetchChain(ctx context.Context, host shardnode.EvidenceHost, id peer.ID, q archive.Request, stop [32]byte, max int, limits Limits) ([]ChainRecord, error) {
	return fetchChain(ctx, host, id, q, stop, max, limits, nil)
}

// Recovery also reports a bad reply after a usable prefix, which FetchChain
// returns successfully so callers can resume at the first missing block.
func fetchChain(ctx context.Context, host shardnode.EvidenceHost, id peer.ID, q archive.Request, stop [32]byte, max int, limits Limits, rejected func(archive.Request, error)) ([]ChainRecord, error) {
	if host == nil || id == "" || !limits.valid() || max < 1 {
		return nil, archive.ErrInvalid
	}
	max = min(max, MaxChainRecords)
	raw, err := archive.EncodeRequest(q)
	if err != nil {
		return nil, err
	}
	payload := make([]byte, 0, 1+2+32+len(raw))
	payload = append(payload, opChain)
	payload = binary.BigEndian.AppendUint16(payload, uint16(max))
	payload = append(append(payload, stop[:]...), raw...)
	answer, err := exchange(ctx, host, id, payload, limits)
	if err != nil {
		return nil, err
	}
	if len(answer) < 1 || int(answer[0]) < 1 || int(answer[0]) > max {
		return nil, fmt.Errorf("%w: invalid chain record count", ErrReplica)
	}
	n, rest := int(answer[0]), answer[1:]
	out := make([]ChainRecord, 0, n)
	want := q
	for i := 0; i < n; i++ {
		if len(rest) < 4 {
			return nil, fmt.Errorf("%w: missing chain record length", ErrReplica)
		}
		size := binary.BigEndian.Uint32(rest[:4])
		if uint64(size) > uint64(len(rest)-4) {
			return nil, fmt.Errorf("%w: truncated chain record", ErrReplica)
		}
		record, err := decodeRecord(want, rest[4:4+size])
		rest = rest[4+size:]
		if err != nil {
			if len(out) > 0 {
				if rejected != nil && err != archive.ErrUnavailable {
					rejected(want, err)
				}
				return out, nil // a usable prefix: the caller asks again from the first block it lacks
			}
			if err == archive.ErrUnavailable && (n != 1 || len(rest) != 0) {
				return nil, fmt.Errorf("%w: unexpected data after unavailable chain head", ErrReplica)
			}
			return nil, err
		}
		out = append(out, ChainRecord{Request: want, Record: record})
		var header gethtypes.Header
		if rlp.DecodeBytes(record.Header, &header) != nil {
			return out, nil
		}
		want.BlockHash = header.ParentHash
	}
	if len(rest) != 0 {
		return nil, fmt.Errorf("%w: trailing chain data", ErrReplica)
	}
	return out, nil
}

// Fetch reads an exact record from one configured replica. Authentication is
// the caller's responsibility; DecodeFor only checks framing and echo.
func Fetch(ctx context.Context, host shardnode.EvidenceHost, id peer.ID, q archive.Request, limits Limits) (*archive.Record, error) {
	if host == nil || id == "" || !limits.valid() {
		return nil, archive.ErrInvalid
	}
	raw, err := archive.EncodeRequest(q)
	if err != nil {
		return nil, err
	}
	answer, err := exchange(ctx, host, id, append([]byte{2}, raw...), limits)
	if err != nil {
		return nil, err
	}
	return decodeRecord(q, answer)
}

// Only an intact refusal echoing this request counts as a miss.
func decodeRecord(q archive.Request, answer []byte) (*archive.Record, error) {
	response, err := archive.DecodeFor(q, answer)
	if err != nil {
		// A bad reply can be retried on restore. ErrInvalid there means the
		// caller's request was invalid, which retrying cannot fix.
		return nil, fmt.Errorf("%w: decoding record response: %v", ErrReplica, err)
	}
	if response.Outcome == archive.Unavailable {
		return nil, archive.ErrUnavailable
	}
	if response.Outcome != archive.OK || response.Record == nil {
		return nil, fmt.Errorf("%w: record response outcome %d", ErrReplica, response.Outcome)
	}
	return response.Record, nil
}

// FetchLatest locates one record by certified shard round. The returned
// record and the server's choice are untrusted until the restorer verifies
// the certificate and compares its state root with the pinned tip.
func FetchLatest(ctx context.Context, host shardnode.EvidenceHost, id peer.ID, query archive.RoundRequest, limits Limits) (archive.Request, *archive.Record, error) {
	if host == nil || id == "" || !limits.valid() {
		return archive.Request{}, nil, archive.ErrInvalid
	}
	raw, err := archive.EncodeRoundRequest(query)
	if err != nil {
		return archive.Request{}, nil, err
	}
	answer, err := exchange(ctx, host, id, append([]byte{3}, raw...), limits)
	if err != nil {
		return archive.Request{}, nil, err
	}
	if len(answer) == 1 && answer[0] == byte(archive.Unavailable) {
		return archive.Request{}, nil, archive.ErrUnavailable
	}
	if len(answer) < 2 || answer[0] != byte(archive.OK) {
		return archive.Request{}, nil, ErrReplica
	}
	response, err := archive.DecodeResponse(answer[1:])
	if err != nil || response.Outcome != archive.OK || response.Record == nil || !sameArchiveContext(response.Request.Context, query.Context) {
		return archive.Request{}, nil, ErrReplica
	}
	return response.Request, response.Record, nil
}

func exchange(parent context.Context, host shardnode.EvidenceHost, id peer.ID, payload []byte, limits Limits) ([]byte, error) {
	ctx, cancel := context.WithTimeout(parent, limits.Deadline)
	defer cancel()
	var last error
	for attempt := 0; attempt <= 8; attempt++ {
		answer, err := exchangeOnce(ctx, host, id, payload)
		if !errors.Is(err, ErrPeerLimit) || attempt == 8 {
			return answer, err
		}
		last = err
		backoff := attempt
		if backoff > 3 {
			backoff = 3
		}
		delay := time.Duration(1<<backoff) * 100 * time.Millisecond
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, errors.Join(last, ctx.Err())
		case <-timer.C:
		}
	}
	return nil, last
}

func exchangeOnce(ctx context.Context, host shardnode.EvidenceHost, id peer.ID, payload []byte) ([]byte, error) {
	gated, _ := host.(*PeerGatedHost)
	put := gated != nil && len(payload) > 0 && (payload[0] == 1 || payload[0] == 5)
	if put && !gated.canPublish() {
		return nil, ErrArchiveReadOnly
	}
	stream, err := host.CreateStream(ctx, id, ProtocolArchive)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrTransport, err)
	}
	defer stream.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = stream.SetDeadline(deadline)
	}
	reset := sync.OnceFunc(func() { _ = stream.Reset() })
	stopReset := context.AfterFunc(ctx, reset)
	defer func() {
		if !stopReset() {
			reset() // Wait for an in-flight reset before closing the stream.
		}
	}()
	if put {
		// Membership may have changed while waiting for the peer slot or opening the stream.
		if !gated.canPublish() {
			reset()
			return nil, ErrArchiveReadOnly
		}
		gated.putAttempts.Add(1)
	}
	if err := writeFrame(stream, payload); err != nil {
		reset()
		return nil, fmt.Errorf("%w: %v", ErrTransport, err)
	}
	answer, err := readFrame(stream, maxArchiveFrameBytes)
	if err != nil {
		reset()
		return nil, fmt.Errorf("%w: %v", ErrTransport, err)
	}
	if resetErr := decodeResetFrame(answer, id, payload); resetErr != nil {
		return nil, resetErr
	}
	return answer, nil
}

func readFrame(r io.Reader, max int) ([]byte, error) {
	var size [4]byte
	if _, err := io.ReadFull(r, size[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(size[:])
	if n == 0 || uint64(n) > uint64(max) {
		return nil, archive.ErrInvalid
	}
	out := make([]byte, 0)
	var chunk [transferChunk]byte
	for remaining := int(n); remaining > 0; {
		step := remaining
		if step > len(chunk) {
			step = len(chunk)
		}
		if _, err := io.ReadFull(r, chunk[:step]); err != nil {
			return nil, err
		}
		out = append(out, chunk[:step]...)
		remaining -= step
	}
	return out, nil
}

func writeFrame(w io.Writer, payload []byte) error {
	if len(payload) == 0 || len(payload) > archive.MaxBundleBytes+archive.MaxRequestBytes+8 {
		return archive.ErrInvalid
	}
	var size [4]byte
	binary.BigEndian.PutUint32(size[:], uint32(len(payload)))
	if n, err := w.Write(size[:]); err != nil {
		return err
	} else if n != len(size) {
		return io.ErrShortWrite
	}
	for off := 0; off < len(payload); {
		end := off + transferChunk
		if end > len(payload) {
			end = len(payload)
		}
		n, err := w.Write(payload[off:end])
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		off += n
	}
	return nil
}
