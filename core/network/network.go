package network

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"reflect"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	libp2pNetwork "github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/unicitynetwork/bft-core/core/logger"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"
)

type (
	MsgQueue interface {
		// Len - returns message queue len
		Len() int
		// PopFront - remove and return first message from queue (queue len is reduced by 1)
		PopFront() any
	}

	SendProtocolDescription struct {
		ProtocolID string
		MsgType    any           // value of the message type of the protocol
		Timeout    time.Duration // timeout per receiver
		// Retries is how many more times a message is sent to a receiver after an attempt that did not deliver it (the stream could not be
		// opened or the message not written, mostly the Timeout running out on a loaded host), while the host is still connected to the
		// receiver. Each attempt has its own Timeout; a receiver that is not connected (down, or never reached) gets no retry.
		Retries int
		// MinRate, when non-zero, is the slowest rate in bytes per second a message is sent at: its size at this rate is added to Timeout.
		MinRate uint64
		// MaxTime bounds all attempts together. Used alone, it gives each attempt
		// the remaining time and allows retries only on stream or connection errors.
		MaxTime func() time.Duration
		// OnlyLatest sends one message at a time to each receiver. The same message is not sent again beside itself, only at once after the
		// first copy has failed. A different message ends the send before it.
		OnlyLatest bool
		// MaxFrameSize, when non-zero, is the receivers' limit: a message with a larger encoding is not sent, and Send returns
		// ErrFrameTooLarge.
		MaxFrameSize uint64
		// Limit, when set, bounds the messages being sent. One over it is not sent, and Send returns ErrSendLimit.
		Limit *SendLimit
	}

	ReceiveProtocolDescription struct {
		ProtocolID string
		// constructor which returns pointer to a data struct into which
		// received message can be stored
		TypeFn  func() any
		Handler libp2pNetwork.StreamHandler
		// AdmitPeer is optional. When set, it is called with the authenticated remote peer ID
		// (s.Conn().RemotePeer()) before every frame is read from a stream, so before anything is
		// decoded or enqueued, and again before each later frame on a stream that survives. A
		// rejected stream is reset and the rejection is logged at a limited rate. It must be cheap
		// and safe for concurrent use. Nil admits everyone (the default). It cannot be combined
		// with Handler, which receives the stream directly and has to do its own admission.
		AdmitPeer func(peer.ID) bool
		// RevalidatePeer is optional and meant to be used together with AdmitPeer. It is called
		// with the authenticated remote peer after a frame has been read and decoded, immediately
		// before the message is enqueued, so a peer whose admission was revoked while the handler
		// was blocked waiting for the frame is not delivered. It must be a cheap, side effect free
		// membership test (unlike AdmitPeer it must not consume a per-peer quota). A rejection
		// resets the stream like an AdmitPeer rejection. Nil does nothing.
		RevalidatePeer func(peer.ID) bool
		// when non-zero, frames with CBOR payload larger than this are rejected before
		// allocation and the payload must be consumed exactly.
		MaxFrameSize uint64
		// Ingress, with MaxFrameSize, reserves each frame's bytes before they are read and keeps the reservation
		// while the message is queued, until the consumer takes it from ReceivedChannel. Register it before ReceivedChannel is called.
		Ingress *IngressBudget
		// IngressOther, when set, is the budget of the peers Known does not name, and Ingress is only for those it names. Known is asked
		// for every frame; a message stays charged where it was when its peer's standing changes.
		IngressOther *IngressBudget
		Known        func(peer.ID) bool
		// Grace and MinRate, when set, replace the fixed read deadline of a stream for frames that may take long: a sender that at any time
		// after Grace is behind MinRate bytes per second is cut off.
		Grace   time.Duration
		MinRate uint64
		// PacePeer restricts pacing to a subset of admitted peers. ReadLimit caps
		// the entire stream, including all frames, independently of its progress.
		// Used without MinRate, it sets the deadline from the start of the handler.
		PacePeer  func(peer.ID) bool
		ReadLimit func() time.Duration
		// OneFrame ends a stream after its first message, so that every message needs its own admission.
		OneFrame bool
	}

	sendProtocolData struct {
		protocolID string
		timeout    time.Duration        // per receiver timeout, ie when sending batch this is for each msg!
		retries    int                  // more attempts per receiver after an undelivered one (SendProtocolDescription.Retries)
		minRate    uint64               // SendProtocolDescription.MinRate
		maxTime    func() time.Duration // SendProtocolDescription.MaxTime
		maxFrame   uint64               // SendProtocolDescription.MaxFrameSize
		limit      *SendLimit           // SendProtocolDescription.Limit
		latest     *latestSend          // SendProtocolDescription.OnlyLatest
	}

	Observability interface {
		Tracer(name string, options ...trace.TracerOption) trace.Tracer
		Meter(name string, opts ...metric.MeterOption) metric.Meter
		Logger() *slog.Logger
	}
)

/*
LibP2PNetwork implements "unicity network" using libp2p.

Zero value is not useable, use one of the constructors to create network!
*/
type LibP2PNetwork struct {
	self          *Peer
	sendProtocols map[reflect.Type]*sendProtocolData
	receivedMsgs  chan any // messages from LibP2PNetwork sent to this peer
	tracer        trace.Tracer
	log           *slog.Logger
	refused       metric.Int64Counter // frames refused before their payload was read, or dropped for their size after it

	// limits the log of streams rejected by a ReceiveProtocolDescription.AdmitPeer callback
	rejectLog rateLimitedLog
	// budgetLog limits the log of frames refused for an ingress budget
	budgetLog rateLimitedLog
	// sizeLog limits the log of messages dropped by their consumer for their size (RefuseSize)
	sizeLog rateLimitedLog
	// malformedLog limits the log lines about messages refused for their structure (StructureChecker)
	malformedLog rateLimitedLog

	// shardValidators, on a root's network for the shards, names the hosts with places of their own (SetShardValidators)
	shardValidators atomic.Pointer[func(peer.ID) bool]
	// rootGate, on a root consensus network, admits and prioritizes received proposals (SetRootConsensusGate, #1113)
	rootGate *rootGate
	// framesHook, when set (tests), observes the per dispatch certification frames cache
	framesHook func(*certificationFrames)

	// ingress are the budgets of the protocols registered with one, released as the consumer takes a message (ReceivedChannel)
	ingressMu sync.Mutex
	ingress   []*IngressBudget
	outOnce   sync.Once
	out       <-chan any
	// done is closed by Close: the forwarder stops, and everything queued or received afterwards is dropped with its reservation released
	done       chan struct{}
	closeOnce  sync.Once
	forwarding atomic.Bool // the forwarder runs (it drains on Close); otherwise Close drains

	// streamReadTimeout, when set (tests), replaces defaultStreamReadTimeout. Set before the first stream arrives, never changed afterwards.
	streamReadTimeout time.Duration

	// sendData sends one message to one receiver (sendMsg; a test seam), connected reports whether the host has a connection to the peer
	sendData  func(ctx context.Context, host *Peer, protocolID string, data []byte, receiverID peer.ID) error
	connected func(peer.ID) bool
	fault     atomic.Pointer[SendFault] // SetSendFault

	// origins, once TrackOrigins was called, hold the authenticated sender and frame size of every received message until the consumer
	// takes them (TakeOrigin); a message dropped before it was queued leaves none
	originsOn atomic.Bool
	originsMu sync.Mutex
	origins   map[any]MessageOrigin
}

// MessageOrigin is where a received message came from: the authenticated remote peer of its stream (s.Conn().RemotePeer()) and the
// size of its wire frame's payload.
type MessageOrigin struct {
	Peer peer.ID
	Size uint64
	At   time.Time // when the message was queued for the consumer
}

// TrackOrigins makes the network keep the origin of every message it queues from now on, until the consumer takes it with TakeOrigin.
// A consumer that calls it must take the origin of every message it receives.
func (n *LibP2PNetwork) TrackOrigins() {
	n.originsMu.Lock()
	defer n.originsMu.Unlock()
	if n.origins == nil {
		n.origins = make(map[any]MessageOrigin)
	}
	n.originsOn.Store(true)
}

// TakeOrigin returns and forgets the origin of a received message: its authenticated sender and frame payload size.
func (n *LibP2PNetwork) TakeOrigin(msg any) (from peer.ID, size uint64, ok bool) {
	o, ok := n.TakeOriginAt(msg)
	return o.Peer, o.Size, ok
}

// TakeOriginAt is TakeOrigin with the time the message was queued.
func (n *LibP2PNetwork) TakeOriginAt(msg any) (MessageOrigin, bool) {
	if !n.originsOn.Load() || !fromStream(msg) {
		return MessageOrigin{}, false
	}
	n.originsMu.Lock()
	defer n.originsMu.Unlock()
	o, ok := n.origins[msg]
	delete(n.origins, msg)
	return o, ok
}

func (n *LibP2PNetwork) recordOrigin(msg any, o MessageOrigin) {
	if !n.originsOn.Load() {
		return
	}
	o.At = time.Now()
	n.originsMu.Lock()
	n.origins[msg] = o
	n.originsMu.Unlock()
}

func (n *LibP2PNetwork) forgetOrigin(msg any) {
	if !n.originsOn.Load() {
		return
	}
	n.originsMu.Lock()
	delete(n.origins, msg)
	n.originsMu.Unlock()
}

// defaultStreamReadTimeout bounds the whole life of an incoming stream on the receiving side, from the start of its handler until the sender
// closes it (the loop in streamHandlerForProtocol waits for a next frame until the sender's Close): it is not per frame.
const defaultStreamReadTimeout = 1000 * time.Millisecond

/*
NewLibP2PNetwork creates a new libp2p network without protocols (protocols need to be
registered separately to make the network actually useful).

In case of slow consumer up to "capacity" messages are buffered, after that messages will be dropped.

Logger (log) is assumed to already have node_id attribute added, won't be added by NW component!
*/
func NewLibP2PNetwork(self *Peer, capacity uint, obs Observability) (*LibP2PNetwork, error) {
	if self == nil {
		return nil, errors.New("peer is nil")
	}

	refused, err := obs.Meter("LibP2PNetwork").Int64Counter("p2p.refused_frames", metric.WithDescription("Number of received frames refused before their payload was read, or dropped for their size after it"))
	if err != nil {
		return nil, fmt.Errorf("creating counter for refused frames: %w", err)
	}
	n := &LibP2PNetwork{
		refused:       refused,
		self:          self,
		sendProtocols: make(map[reflect.Type]*sendProtocolData),
		receivedMsgs:  make(chan any, capacity),
		done:          make(chan struct{}),
		tracer:        obs.Tracer("LibP2PNetwork"),
		log:           obs.Logger(),
		sendData:      sendMsg,
	}
	n.connected = func(id peer.ID) bool { return self.Network().Connectedness(id) == libp2pNetwork.Connected }
	return n, nil
}

// ConnectedTo reports whether this host has a connection to the peer.
func (n *LibP2PNetwork) ConnectedTo(id peer.ID) bool { return n.connected(id) }

// ReceivedChannel is the channel of received messages. Without an ingress budget it is the buffered receive queue itself, so a consumer
// sees the backlog (len) and can coalesce it. With an ingress budget registered, a forwarder hands each queued message over and releases
// its reservation once the consumer takes it, whoever the consumer is; the channel is then unbuffered. With only budgets the consumer
// releases (ShardNetwork), it is the queue itself again, and the consumer calls Delivered.
func (n *LibP2PNetwork) ReceivedChannel() <-chan any {
	n.outOnce.Do(func() {
		n.ingressMu.Lock()
		budgets := n.ingress
		n.ingressMu.Unlock()
		if !slices.ContainsFunc(budgets, func(b *IngressBudget) bool { return !b.consumerReleases }) {
			n.out = n.receivedMsgs
			return
		}
		out := make(chan any)
		n.out = out
		n.forwarding.Store(true)
		go n.forward(out)
	})
	return n.out
}

// Send - send a single message to one or more peers asynchronously
func (n *LibP2PNetwork) Send(ctx context.Context, msg any, receivers ...peer.ID) error {
	if len(receivers) == 0 {
		return nil // no one to send message in single-node partition
		// it seems that current codebase depends on this behavior (returning nil instead of error)
		//return errors.New("at least one receiver ID must be provided")
	}

	p, f := n.sendProtocols[reflect.TypeOf(msg)]
	if !f {
		return fmt.Errorf("no protocol registered for messages of type %T", msg)
	}
	if err := n.sendAsync(ctx, p, msg, receivers); err != nil {
		return fmt.Errorf("sending message: %w", err)
	}
	return nil
}

// SendMsgs - synchronously send a collection of the same type messages to peer (method can block)
// Returns successfully when all bytes have been written to the output buffer
// If during writing, the other side closes or resets the stream, an error will be returned
// However, this does not mean application level synchronization; messages can still be lost without the sender knowing
func (n *LibP2PNetwork) SendMsgs(ctx context.Context, messages MsgQueue, receiver peer.ID) (resErr error) {
	ctx, span := n.tracer.Start(ctx, "network.SenMsgs", trace.WithAttributes(attribute.Stringer("receiver", receiver)))
	defer span.End()
	var stream libp2pNetwork.Stream
	var err error
	for messages.Len() > 0 {
		msg := messages.PopFront()
		// create a stream with first message
		if stream == nil {
			p, f := n.sendProtocols[reflect.TypeOf(msg)]
			if !f {
				return fmt.Errorf("no protocol registered for messages of type %T", msg)
			}
			stream, err = n.self.CreateStream(ctx, receiver, p.protocolID)
			if err != nil {
				return fmt.Errorf("opening p2p stream %w", err)
			}
		}
		var data []byte
		data, err = serializeMsg(msg)
		if err != nil {
			// if serialization fails, then still try to send the rest
			resErr = errors.Join(resErr, fmt.Errorf("serializing message: %w", err))
			continue
		}

		// write message
		if _, err = stream.Write(data); err != nil {
			// return error on stream write error; it is unlikely that the other side is still able to process messages
			return errors.Join(resErr, fmt.Errorf("stream write error: %w", err))
		}
	}
	return nil
}

func (n *LibP2PNetwork) sendAsync(ctx context.Context, protocol *sendProtocolData, msg any, receivers []peer.ID) error {
	if protocol.limit != nil { // before the message is encoded
		return n.sendLimited(ctx, protocol, msg, receivers)
	}
	return n.sendEncoded(ctx, protocol, msg, receivers, nil)
}

// sendLimited sends to each receiver on its own, within the protocol's limit.
func (n *LibP2PNetwork) sendLimited(ctx context.Context, protocol *sendProtocolData, msg any, receivers []peer.ID) (rErr error) {
	for _, receiver := range receivers {
		done, err := protocol.limit.begin(receiver)
		if err == nil {
			err = n.sendEncoded(ctx, protocol, msg, []peer.ID{receiver}, done)
		}
		if err != nil {
			rErr = errors.Join(rErr, fmt.Errorf("%s to %s: %w", protocol.protocolID, receiver, err))
		}
	}
	return rErr
}

// sendEncoded calls done, when set, once the message to the only receiver is sent or given up.
func (n *LibP2PNetwork) sendEncoded(ctx context.Context, protocol *sendProtocolData, msg any, receivers []peer.ID, done *limitedSend) error {
	ctx, span := n.tracer.Start(ctx, "LibP2PNetwork.sendAsync")
	defer span.End()
	started := false
	defer func() {
		if !started {
			done.end()
		}
	}()

	data, err := serializeMsg(msg)
	if err != nil {
		return fmt.Errorf("serializing message: %w", err)
	}
	if payload, _ := binary.Uvarint(data); protocol.maxFrame > 0 && payload > protocol.maxFrame {
		return fmt.Errorf("%w: %s of %d bytes, the limit is %d", ErrFrameTooLarge, protocol.protocolID, payload, protocol.maxFrame)
	}

	if err := done.charge(int64(len(data))); err != nil {
		return err
	}

	for _, receiver := range receivers {
		// loop-back for self-messages as libp2p would otherwise error:
		// open stream error: failed to dial: dial to self attempted
		if receiver == n.self.ID() {
			if err = n.receivedMsg(n.self.ID(), protocol.protocolID, msg); err != nil {
				// todo: this must be improved loop-back should not fail
				n.log.WarnContext(ctx, "message loop-back failed", logger.Error(err))
			}
			continue
		}
		started = true
		sendCtx, pending := ctx, (*pendingSend)(nil)
		if protocol.latest != nil {
			var ok bool
			if pending, sendCtx, ok = protocol.latest.begin(ctx, receiver, data); !ok {
				done.end()
				continue
			}
		}
		watched := WatchSend(ctx)
		go func(ctx context.Context) {
			defer done.end()
			err := n.sendInBackground(ctx, protocol, data, receiver, watched)
			for pending != nil {
				repeat, ok := protocol.latest.end(receiver, pending, protocol.retryable(err))
				if !ok {
					return
				}
				err = n.sendInBackground(repeat, protocol, data, receiver, WatchSend(repeat))
			}
		}(sendCtx)
	}
	return nil
}

// errSendRefused is a send its SendWatch refused.
var errSendRefused = errors.New("the message is not to be sent any more")

type sendLogKey struct{}

// WithSendLog adds message identifiers to the outcome of each background send.
// The fields must remain immutable until the sends finish.
func WithSendLog(ctx context.Context, fields ...slog.Attr) context.Context {
	return context.WithValue(ctx, sendLogKey{}, fields)
}

// sendInBackground sends data to the receiver unless watched, the answer of the SendWatch, is nil.
func (n *LibP2PNetwork) sendInBackground(ctx context.Context, protocol *sendProtocolData, data []byte, receiverID peer.ID, watched func(cancelled bool)) error {
	if watched == nil {
		return errSendRefused
	}
	ctx, span := n.tracer.Start(ctx, "LibP2PNetwork.sendAsync.func", trace.WithNewRoot(), trace.WithLinks(trace.LinkFromContext(ctx)), trace.WithAttributes(attribute.String("protocol", protocol.protocolID)))
	defer span.End()
	// network nodes
	start := time.Now()
	attempts, err := n.sendWithRetries(ctx, n.self, protocol, data, receiverID)
	watched(err != nil && errors.Is(ctx.Err(), context.Canceled))
	if fields, ok := ctx.Value(sendLogKey{}).([]slog.Attr); ok {
		level := slog.LevelDebug
		if err != nil && !errors.Is(ctx.Err(), context.Canceled) {
			level = slog.LevelWarn
		}
		if n.log.Enabled(ctx, level) {
			attrs := []slog.Attr{
				slog.String("protocol", protocol.protocolID), slog.String("to", receiverID.String()),
				slog.Int("bytes", len(data)), slog.Int("attempts", attempts), slog.Duration("elapsed", time.Since(start)),
			}
			if err != nil {
				attrs = append(attrs, logger.Error(err))
			} else {
				attrs = append(attrs, slog.String("outcome", "written"))
			}
			n.log.LogAttrs(ctx, level, "p2p send result", append(attrs, fields...)...)
		}
		return err
	}
	if err != nil {
		level := slog.LevelWarn
		if errors.Is(ctx.Err(), context.Canceled) {
			level = slog.LevelDebug // the sender no longer wants it sent
		}
		n.log.Log(ctx, level, fmt.Sprintf("sending %s to %v (%d attempts)", protocol.protocolID, receiverID, attempts), logger.Error(err))
	}
	return err
}

func (p *sendProtocolData) hasAttemptTimeout() bool {
	return p.maxTime == nil || p.timeout != 0 || p.minRate != 0
}

// A protocol using only MaxTime has one deadline for the whole transfer. A queued
// repeat must respect it too, even if the stream reports its timeout before ctx does.
func (p *sendProtocolData) retryable(err error) bool {
	if p.hasAttemptTimeout() {
		return err != nil
	}
	var timeout net.Error
	return errors.Is(err, ErrNotDelivered) && !errors.Is(err, context.DeadlineExceeded) &&
		!errors.Is(err, context.Canceled) && !(errors.As(err, &timeout) && timeout.Timeout())
}

// sendWithRetries sends data to the receiver, each attempt with the protocol's timeout, and again (up to protocol.retries more times) while
// an attempt reported ErrNotDelivered and the host is still connected to the receiver. It returns the number of attempts and the last error.
//
// The root consensus has no other repair for a lost proposal or vote, and timeout votes are repeated only every local timeout: on a loaded
// host the per-message deadline loses messages to live peers (11-30% of the timeout votes in the 128-root runs), and with exactly a quorum
// live every lost one stalls the round (#982).
//
// A failed attempt does not prove that the receiver did not get the message: a write can fail after the receiver has read all of it. A
// repeat is safe because it is the same serialized statement, not because the first copy is known to be lost: the bytes are encoded once,
// before the receivers' goroutines, and nothing is signed again, so a receiver that gets two copies handles the second as the duplicate it
// is (a duplicate vote or timeout vote is refused and counts no weight; a repeated proposal meets the round's voting rules again).
//
// Only an attempt to a peer the host is connected to is repeated, and a repeat never dials: connectedness is checked again after the delay
// (it may have ended meanwhile) and the repeat runs under libp2p's no-dial context, so a peer that disconnected between the check and the
// stream is not dialed. The first attempt dials as before. The delay before repeat k is k times 100-200 ms, spreading the repeats of a
// burst; it ends when ctx does. All attempts and delays together take no longer than protocol.maxTime.
func (n *LibP2PNetwork) sendWithRetries(ctx context.Context, host *Peer, protocol *sendProtocolData, data []byte, receiverID peer.ID) (int, error) {
	if protocol.maxTime != nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, protocol.maxTime())
		defer cancel()
	}
	attempts := 0
	attempt := func(ctx context.Context) error {
		attempts++
		send, faultErr := true, error(nil)
		if f := n.fault.Load(); f != nil {
			if send, faultErr = (*f)(protocol.protocolID, receiverID, attempts); !send {
				return faultErr
			}
		}
		if protocol.hasAttemptTimeout() {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, protocol.timeout+atRate(uint64(len(data)), protocol.minRate))
			defer cancel()
		}
		if err := n.sendData(ctx, host, protocol.protocolID, data, receiverID); err != nil {
			return err
		}
		return faultErr
	}
	err := attempt(ctx)
	for attempts <= protocol.retries && errors.Is(err, ErrNotDelivered) && protocol.retryable(err) && n.connected(receiverID) {
		delay := time.Duration(attempts) * (100*time.Millisecond + rand.N(100*time.Millisecond)) // #nosec G404 jitter, not security
		select {
		case <-ctx.Done():
			return attempts, errors.Join(err, ctx.Err())
		case <-time.After(delay):
		}
		if ctx.Err() != nil {
			return attempts, errors.Join(err, ctx.Err())
		}
		if !n.connected(receiverID) {
			break // disconnected during the delay: a repeat would have to dial
		}
		err = attempt(libp2pNetwork.WithNoDial(ctx, "repeat of an undelivered consensus message"))
	}
	if err != nil && ctx.Err() != nil {
		return attempts, errors.Join(err, ctx.Err())
	}
	return attempts, err
}

// ErrFrameTooLarge is a message, sent or received, over the frame limit of its protocol.
var ErrFrameTooLarge = errors.New("frame over the limit of its protocol")

// atRate is how long n bytes take at rate bytes per second, zero without a rate.
func atRate(n, rate uint64) time.Duration {
	if rate == 0 {
		return 0
	}
	return time.Duration(float64(n) / float64(rate) * float64(time.Second))
}

// pacedReader budgets for the bytes read so far and one more chunk.
type pacedReader struct {
	libp2pNetwork.Stream
	start     time.Time
	grace     time.Duration
	rate      uint64
	n         uint64
	limit     time.Time
	eligible  func(peer.ID) bool
}

func (r *pacedReader) Read(p []byte) (int, error) {
	deadline := r.start.Add(r.grace + atRate(r.n+frameReadChunk, r.rate))
	if !r.limit.IsZero() && deadline.After(r.limit) {
		deadline = r.limit
	}
	if r.eligible != nil && !r.eligible(r.Conn().RemotePeer()) {
		deadline = r.start.Add(defaultStreamReadTimeout)
	}
	if err := r.SetReadDeadline(deadline); err != nil {
		return 0, err
	}
	n, err := r.Stream.Read(p)
	r.n += uint64(n) /* #nosec G115 not negative */
	return n, err
}

// ErrNotDelivered marks a send whose delivery is not confirmed: the stream was not opened, or writing the message failed. After a failed
// write the receiver may still have the whole message; the error says only that the sender cannot count it as delivered.
var ErrNotDelivered = errors.New("message not delivered")

// notDelivered is a send error that is ErrNotDelivered (delivery not confirmed), with the message of the error it wraps.
type notDelivered struct{ err error }

func (e notDelivered) Error() string        { return e.err.Error() }
func (e notDelivered) Unwrap() error        { return e.err }
func (e notDelivered) Is(target error) bool { return target == ErrNotDelivered }

// SendFault decides the fate of one send attempt (attempt counts from 1). With send false the attempt is not made and fails with err (a lost
// message). With send true it is made, and if it succeeds it still fails with err when err is not nil (the receiver has the message, the
// sender sees an error). An error wrapping ErrNotDelivered may be repeated by the network; any other is final.
type SendFault func(protocolID string, receiver peer.ID, attempt int) (send bool, err error)

// SetSendFault puts f in front of every send attempt to another peer: a fault injection point for tests of lossy links (nil removes it). It
// is never set in production.
func (n *LibP2PNetwork) SetSendFault(f SendFault) {
	if f == nil {
		n.fault.Store(nil)
		return
	}
	n.fault.Store(&f)
}

func sendMsg(ctx context.Context, host *Peer, protocolID string, data []byte, receiverID peer.ID) error {
	s, err := host.CreateStream(ctx, receiverID, protocolID)
	if err != nil {
		err = fmt.Errorf("open p2p stream: %w", err)
		if lazyHandshakeRefused(err) {
			return err // the peer does not speak the protocol: a repeat would be refused too
		}
		return notDelivered{err}
	}
	return writeMsg(ctx, s, data)
}

func writeMsg(ctx context.Context, s libp2pNetwork.Stream, data []byte) (err error) {
	// Opening a stream observes ctx, but an open stream needs an explicit
	// reset to interrupt a write when its delivery lifetime ends.
	resetDone := make(chan struct{})
	stopReset := context.AfterFunc(ctx, func() {
		defer close(resetDone)
		_ = s.Reset()
	})
	defer func() {
		if !stopReset() {
			<-resetDone
		}
		if closeErr := s.Close(); closeErr != nil {
			err = errors.Join(err, fmt.Errorf("closing p2p stream: %w", closeErr))
		}
	}()
	if deadline, ok := ctx.Deadline(); ok {
		if err = s.SetWriteDeadline(deadline); err != nil {
			return notDelivered{fmt.Errorf("error setting write deadline: %w", err)}
		}
	}
	if err = ctx.Err(); err != nil {
		return notDelivered{err}
	}
	if _, err = s.Write(data); err != nil {
		err = fmt.Errorf("writing data to p2p stream: %w", err)
		if lazyHandshakeRefused(err) {
			return err
		}
		return notDelivered{errors.Join(err, ctx.Err())}
	}
	// done close the stream
	return nil
}

// rejectLogInterval is the minimum time between two log lines about rejected peers.
const rejectLogInterval = 10 * time.Second

// rateLimitedLog allows one log line per interval and counts the rest.
type rateLimitedLog struct {
	mu         sync.Mutex
	last       time.Time
	suppressed uint64
}

// allow reports whether a line may be logged now and, if so, how many were suppressed since the
// previous one.
func (l *rateLimitedLog) allow(now time.Time) (bool, uint64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.last.IsZero() && now.Sub(l.last) < rejectLogInterval {
		l.suppressed++
		return false, 0
	}
	l.last = now
	n := l.suppressed
	l.suppressed = 0
	return true, n
}

// StructureChecker is implemented by a message type that can tell whether a decoded value has every part that each valid value of the
// type has (a body, the nested parts, no missing list entries) and no identifier far beyond any real one. A decoder turns an absent part
// into a nil pointer or a nil entry and takes an identifier of any length, so the network asks every received message that implements it
// right after decoding and refuses one that fails, before it is queued. The check is about structure only: it must be cheap, must not
// panic on any decoded value, and must not refuse a message its validation accepts.
type StructureChecker interface {
	CheckStructure() error
}

// CheckStructure is the structure check of a message that has one; any other value passes. A consumer whose network may be another one
// than this (a test network, a wrapper) calls it itself before it reads a received message.
func CheckStructure(msg any) error {
	if c, ok := msg.(StructureChecker); ok {
		return c.CheckStructure()
	}
	return nil
}

func (n *LibP2PNetwork) logMalformed(protocolID string, from peer.ID, err error) {
	if ok, suppressed := n.malformedLog.allow(time.Now()); ok {
		n.log.Warn(fmt.Sprintf("refused a malformed %q message from peer %s (%d similar refusals not logged)", protocolID, from, suppressed), logger.Error(err))
	}
}

func (n *LibP2PNetwork) logRejectedPeer(protocolID string, from peer.ID) {
	if ok, suppressed := n.rejectLog.allow(time.Now()); ok {
		n.log.Warn(fmt.Sprintf("rejected %q stream from peer %s that is not admitted (%d similar rejections not logged)", protocolID, from, suppressed))
	}
}

/*
streamHandlerForProtocol returns libp2p stream handler for given protocolID.
The "ctor" is constructor which returns pointer to a data struct into which
incoming message can be stored.
*/
// forward hands each queued message to the consumer and releases its reservation once taken. On Close it stops: the message it holds
// and everything still queued are dropped and released, each exactly once (Delivered forgets a message it released).
func (n *LibP2PNetwork) forward(out chan<- any) {
	defer close(out)
	for {
		select {
		case <-n.done:
			n.drain()
			return
		case msg := <-n.receivedMsgs:
			select {
			case out <- msg:
				n.Delivered(msg)
			case <-n.done:
				n.Delivered(msg)
				n.drain()
				return
			}
		}
	}
}

// drain drops every queued message, releasing its reservation.
func (n *LibP2PNetwork) drain() {
	for {
		select {
		case msg := <-n.receivedMsgs:
			n.Delivered(msg)
			n.forgetOrigin(msg)
		default:
			return
		}
	}
}

// Close stops the delivery of received messages: every message queued now or received later is dropped, with its reservation released
// under an ingress budget. It is idempotent. The consumer's channel is closed only for a network with an ingress budget, once its
// forwarder has stopped. An unbudgeted network's channel is the receive queue itself, which stream handlers may still be sending to, so it
// is never closed: its consumer stops through its own context.
func (n *LibP2PNetwork) Close() {
	n.closeOnce.Do(func() {
		close(n.done)
		for _, p := range n.sendProtocols {
			if p.latest != nil {
				p.latest.close()
			}
		}
		if !n.forwarding.Load() {
			n.drain()
		}
	})
}

// Delivered releases the ingress reservation of a message taken from the receive queue (a no-op for other messages).
func (n *LibP2PNetwork) Delivered(msg any) {
	n.ingressMu.Lock()
	budgets := n.ingress
	n.ingressMu.Unlock()
	for _, b := range budgets {
		if b.delivered(msg) {
			return
		}
	}
}

func (n *LibP2PNetwork) streamHandlerForProtocol(p ReceiveProtocolDescription) libp2pNetwork.StreamHandler {
	protocolID, ctor, maxFrame, admit, revalidate := p.ProtocolID, p.TypeFn, p.MaxFrameSize, p.AdmitPeer, p.RevalidatePeer
	return func(s libp2pNetwork.Stream) {
		success := false
		defer func() {
			if success {
				if err := s.Close(); err != nil {
					n.log.Warn(fmt.Sprintf("closing p2p stream %q", protocolID), logger.Error(err))
				}
			} else {
				// stop writing to us, we have stopped reading
				if err := s.Reset(); err != nil {
					n.log.Warn(fmt.Sprintf("reset p2p stream %q", protocolID), logger.Error(err))
				}
			}
		}()
		// set reader timeout - node should not wait here forever
		timeout := n.streamReadTimeout
		if timeout == 0 {
			timeout = defaultStreamReadTimeout
			if p.MinRate == 0 && p.ReadLimit != nil {
				timeout = p.ReadLimit()
			}
		}
		start := time.Now()
		err := s.SetReadDeadline(start.Add(timeout))
		if err != nil {
			n.log.Warn(fmt.Sprintf("failed to set read deadline for stream %q", protocolID))
			return
		}
		remote := s.Conn().RemotePeer()
		reader := bufio.NewReader(s)
		var paced *pacedReader
		if p.MinRate > 0 && (p.PacePeer == nil || p.PacePeer(remote)) {
			paced = &pacedReader{Stream: s, start: start, grace: p.Grace, rate: p.MinRate, eligible: p.PacePeer}
			if p.ReadLimit != nil {
				limit := p.ReadLimit()
				if n.streamReadTimeout != 0 {
					limit = n.streamReadTimeout
				}
				paced.limit = start.Add(limit)
			}
			reader = bufio.NewReaderSize(paced, frameReadChunk)
		}
		for {
			// admission is decided on the authenticated peer before a frame is read, and again for
			// every later frame of a stream that survives (the stream is reset on rejection)
			if admit != nil && !admit(remote) {
				n.logRejectedPeer(protocolID, remote)
				return
			}
			msg := ctor()
			ingress := p.Ingress
			if p.IngressOther != nil && !p.Known(remote) {
				ingress = p.IngressOther
			}
			var charge ingressCharge
			var frame uint64
			switch {
			case ingress != nil:
				var length uint64
				if length, err = readFrameLength(reader, maxFrame); err == nil {
					frame = length
					if ingress.shared {
						charge = ingressCharge{peer: remote}
						if err = readFrameInSteps(reader, msg, length, chargeStep, func(more int64) error { return ingress.grow(&charge, more) }); err != nil {
							ingress.release(charge)
						}
						break
					}
					var ok bool
					if charge, ok = ingress.reserve(remote, int64(length)); !ok { /* #nosec G115 bounded by maxFrame */
						n.refuseForBudget(protocolID, remote, fmt.Sprintf("a frame of %d bytes", length))
						return
					}
					if err = readFramePayload(reader, msg, length); err != nil {
						ingress.release(charge)
					}
				}
			case maxFrame > 0:
				if frame, err = readFrameLength(reader, maxFrame); err == nil {
					err = readFramePayload(reader, msg, frame)
				}
			default:
				frame, err = deserializeMsgCounted(reader, msg)
			}
			if err != nil {
				if errors.Is(err, io.EOF) {
					break
				}
				if errors.Is(err, errIngressBudget) {
					n.refuseForBudget(protocolID, remote, err.Error())
					return
				}
				n.log.Warn(fmt.Sprintf("reading %q message from %s", protocolID, remote), logger.Error(err))
				if errors.Is(err, ErrFrameTooLarge) {
					n.countRefused(protocolID, "size")
				}
				return
			}
			// a message that lacks a part every message of its type has, or carries an oversized identifier, is refused here, decoded and
			// not yet visible to anybody: the consumer, its handlers, its logging and its taps never see it (the stream is reset)
			if err = CheckStructure(msg); err != nil {
				if ingress != nil {
					ingress.release(charge)
				}
				n.logMalformed(protocolID, remote, err)
				return
			}
			// the check above ran before a possibly long wait for this frame: the peer may have been
			// revoked meanwhile, and a frame written after the revocation must not be delivered
			if revalidate != nil && !revalidate(remote) {
				if ingress != nil {
					ingress.release(charge)
				}
				n.logRejectedPeer(protocolID, remote)
				return
			}
			if ingress != nil {
				ingress.queue(msg, charge) // before it is visible to the consumer, so Delivered always finds it
			}
			n.recordOrigin(msg, MessageOrigin{Peer: remote, Size: frame}) // likewise before the consumer can take the message
			if err = n.receivedMsg(s.Conn().RemotePeer(), protocolID, msg); err != nil {
				if ingress != nil {
					ingress.delivered(msg) // dropped: released
				}
				n.forgetOrigin(msg)
				// log error, but also reset the stream to signal that node is not able to consume more messages
				n.log.Warn(fmt.Sprintf("failed to process message: %v", err))
				return
			}
			if p.OneFrame {
				break
			}
		}
		success = true
	}
}

func (n *LibP2PNetwork) refuseForBudget(protocolID string, from peer.ID, what string) {
	n.countRefused(protocolID, "budget")
	if ok, suppressed := n.budgetLog.allow(time.Now()); ok {
		n.log.Warn(fmt.Sprintf("refusing a %q message from %s, its places are taken: %s (%d similar refusals not logged)", protocolID, from, what, suppressed))
	}
}

// RefuseSize counts and logs a received message its consumer drops because a part of it is too large.
func (n *LibP2PNetwork) RefuseSize(protocolID string, from peer.ID, what string) {
	n.countRefused(protocolID, "size")
	if ok, suppressed := n.sizeLog.allow(time.Now()); ok {
		n.log.Warn(fmt.Sprintf("dropped a %q message from %s, it is too large: %s (%d similar messages not logged)", protocolID, from, what, suppressed))
	}
}

func (n *LibP2PNetwork) countRefused(protocolID, reason string) {
	n.refused.Add(context.Background(), 1, metric.WithAttributes(attribute.String("protocol", protocolID), attribute.String("reason", reason)))
}

func (n *LibP2PNetwork) receivedMsg(from peer.ID, protocolID string, msg any) error {
	select {
	case <-n.done:
		return fmt.Errorf("dropping %s message from %s: the network is closed", protocolID, from)
	default:
	}
	select {
	case n.receivedMsgs <- msg:
	default:
		return fmt.Errorf("dropping %s message from %s because of slow consumer", protocolID, from)
	}
	select {
	case <-n.done: // closed while this message was being enqueued: whoever drained before it arrived missed it
		n.drain()
	default:
	}
	return nil
}

func (n *LibP2PNetwork) RegisterReceiveProtocols(protocols []ReceiveProtocolDescription) error {
	if len(protocols) == 0 {
		return errors.New("at least one protocol description must be given")
	}

	for _, p := range protocols {
		if err := n.registerReceiveProtocol(p); err != nil {
			return fmt.Errorf("registering protocol %q: %w", p.ProtocolID, err)
		}
	}

	return nil
}

func (n *LibP2PNetwork) registerReceiveProtocol(protoc ReceiveProtocolDescription) error {
	if protoc.ProtocolID == "" {
		return errors.New("protocol ID must be assigned")
	}
	if slices.Contains(n.self.host.Mux().Protocols(), protocol.ID(protoc.ProtocolID)) {
		return fmt.Errorf("protocol %q is already registered", protoc.ProtocolID)
	}

	if protoc.Handler != nil {
		if protoc.AdmitPeer != nil {
			return errors.New("peer admission can not be combined with a custom stream handler")
		}
		n.self.RegisterProtocolHandler(protoc.ProtocolID, protoc.Handler)
		return nil
	}

	if protoc.TypeFn == nil {
		return errors.New("data struct constructor or handler must be assigned")
	}
	msg := protoc.TypeFn()
	if msg == nil {
		return errors.New("data struct constructor returns nil")
	}
	switch typ := reflect.TypeOf(msg); typ.Kind() {
	case reflect.Pointer:
		if typ.Elem().Kind() != reflect.Struct {
			return fmt.Errorf("data struct constructor must return pointer to struct but returns %s", typ)
		}
		if reflect.ValueOf(msg).IsNil() {
			return fmt.Errorf("data struct constructor returns uninitialized pointer")
		}
	default:
		return fmt.Errorf("data struct constructor must return pointer to struct but returns %s", typ)
	}

	if protoc.IngressOther != nil && (protoc.Ingress == nil || protoc.Known == nil) {
		return errors.New("an ingress budget for other hosts needs one for the known hosts and a way to tell them")
	}
	if protoc.Ingress != nil {
		if protoc.MaxFrameSize == 0 {
			return errors.New("an ingress budget needs a frame limit")
		}
		n.ingressMu.Lock()
		for _, b := range []*IngressBudget{protoc.Ingress, protoc.IngressOther} {
			if b != nil && !slices.Contains(n.ingress, b) { // protocols can share a budget
				n.ingress = append(n.ingress, b)
			}
		}
		n.ingressMu.Unlock()
	}
	n.self.RegisterProtocolHandler(protoc.ProtocolID, n.streamHandlerForProtocol(protoc))
	return nil
}

/*
RegisterSendProtocols allows to register multiple send protocols with single call.
It calls "registerSendProtocol" for each element in the "protocols" parameter.
*/
func (n *LibP2PNetwork) RegisterSendProtocols(protocols []SendProtocolDescription) error {
	if len(protocols) == 0 {
		return errors.New("at least one protocol description must be given")
	}

	for _, pd := range protocols {
		if err := n.registerSendProtocol(pd); err != nil {
			return fmt.Errorf("registering protocol %q: %w", pd.ProtocolID, err)
		}
	}
	return nil
}

func (n *LibP2PNetwork) registerSendProtocol(protocol SendProtocolDescription) error {
	if protocol.ProtocolID == "" {
		return errors.New("protocol ID must be assigned")
	}

	if protocol.Timeout < 0 {
		return fmt.Errorf("negative duration is not allowed for timeout, got %s for %s", protocol.Timeout, protocol.ProtocolID)
	}

	typ := reflect.TypeOf(protocol.MsgType)
	if typ == nil {
		return errors.New("message data type must be assigned")
	}
	if typ.Kind() != reflect.Struct {
		return fmt.Errorf("message data type must be struct, got %T", protocol.MsgType)
	}

	if spd, ok := n.sendProtocols[typ]; ok {
		return fmt.Errorf("data type %s has been already registered for protocol %s", typ, spd.protocolID)
	}

	if protocol.Retries < 0 {
		return fmt.Errorf("negative retry count is not allowed, got %d for %s", protocol.Retries, protocol.ProtocolID)
	}
	spx := &sendProtocolData{protocolID: protocol.ProtocolID, timeout: protocol.Timeout, retries: protocol.Retries,
		minRate: protocol.MinRate, maxTime: protocol.MaxTime, maxFrame: protocol.MaxFrameSize, limit: protocol.Limit}
	if protocol.OnlyLatest {
		spx.latest = &latestSend{}
	}
	n.sendProtocols[typ] = spx
	n.sendProtocols[reflect.PointerTo(typ)] = spx
	return nil
}
