package rootchain

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"
	"golang.org/x/sync/errgroup"

	"github.com/unicitynetwork/bft-core/core/debug"
	"github.com/unicitynetwork/bft-core/core/logger"
	"github.com/unicitynetwork/bft-core/core/network"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/network/protocol/handshake"
	"github.com/unicitynetwork/bft-core/core/observability"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/zkverifier"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
	"github.com/unicitynetwork/bft-go-base/types"
)

type (
	PartitionNet interface {
		Send(ctx context.Context, msg any, receivers ...peer.ID) error
		// SendCertificationResponse sends the response using the best protocol version
		// supported by each receiver.
		SendCertificationResponse(ctx context.Context, cr *certification.CertificationResponse, receivers ...peer.ID) error
		ReceivedChannel() <-chan any
		// TakeOrigin returns the authenticated sender of a message from ReceivedChannel and forgets it; ok is false for a message
		// without one.
		TakeOrigin(msg any) (from peer.ID, size uint64, ok bool)
	}

	// RequestViewSource is the optional capability of a ConsensusManager that selects the view-aware branch of collector
	// admission (Q2-C3). RequestView resolves, from the committed activation history and the verified parent state, the
	// authenticated request view of the shard for collection. enabled is false for a manager that keeps the legacy dispatch,
	// which then admits, dispatches proofs and counts under the committed ShardInfo exactly as before. A resolution error with
	// enabled true is a refusal: nothing is answered from the committed ShardInfo instead.
	RequestViewSource interface {
		RequestView(partition types.PartitionID, shard types.ShardID) (view *storage.RequestRoundView, enabled bool, err error)
	}

	Observability interface {
		Meter(name string, opts ...metric.MeterOption) metric.Meter
		Tracer(name string, options ...trace.TracerOption) trace.Tracer
		Logger() *slog.Logger
	}

	ConsensusManager interface {
		// RequestCertification accepts certification requests with proof of quorum or no-quorum.
		RequestCertification(ctx context.Context, cr consensus.IRChangeRequest) error
		// CertificationResult read the channel to receive certification results
		CertificationResult() <-chan *certification.CertificationResponse
		ShardInfo(partition types.PartitionID, shard types.ShardID) (*storage.ShardInfo, error)
		// Run consensus algorithm
		Run(ctx context.Context) error
	}

	Node struct {
		peer             *network.Peer // p2p network host for partition
		receiverID       string
		incomingRequests *CertRequestBuffer
		subscription     *Subscriptions
		net              PartitionNet
		consensusManager ConsensusManager
		zkRegistry       *zkverifier.Registry
		offers           EntryOffers // nil: the legacy certificate protocol only
		qualityScope     func(types.PartitionID, types.ShardID) bool
		qualityLookup    func(network.QualityPairKey) ([]byte, error)
		handshakes       *answerLimit
		early            *earlyRequests // near-future requests held until the committed context advances (#1032)
		afterCount       func()         // tests only: called between counting a request and handing its outcome over
		epochMu          sync.Mutex
		seenEpoch        uint64
		seenEpochSet     bool
		// the root epoch the subscriptions were last validated in (owned by handleConsensus)
		subsEpoch    uint64
		subsEpochSet bool

		log    *slog.Logger
		tracer trace.Tracer

		execMsgCnt metric.Int64Counter
	}
)

// New creates a new instance of the root chain node
func New(
	peer *network.Peer,
	pNet PartitionNet,
	cm ConsensusManager,
	observe Observability,
) (*Node, error) {
	if peer == nil {
		return nil, fmt.Errorf("partition listener is nil")
	}
	if pNet == nil {
		return nil, fmt.Errorf("network is nil")
	}

	meter := observe.Meter("rootchain.node")
	reqBuf, err := NewCertificationRequestBuffer(meter)
	if err != nil {
		return nil, fmt.Errorf("creating request buffer: %w", err)
	}
	subs, err := NewSubscriptions(pNet.SendCertificationResponse, observe)
	if err != nil {
		return nil, fmt.Errorf("creating subscribers list: %w", err)
	}
	node := &Node{
		peer:             peer,
		incomingRequests: reqBuf,
		subscription:     subs,
		net:              pNet,
		consensusManager: cm,
		zkRegistry:       zkverifier.NewRegistry(),
		handshakes:       newAnswerLimit(),
		early:            newEarlyRequests(),
		log:              observe.Logger(),
		tracer:           observe.Tracer("rootchain.node"),
	}
	if conf := peer.Configuration(); conf != nil {
		node.receiverID = conf.ID.String()
	}
	if err := node.initMetrics(meter); err != nil {
		return nil, fmt.Errorf("initializing metrics: %w", err)
	}

	observe.Logger().Info("Root node initialized with per-partition ZK proof verification")

	return node, nil
}

// SetEntryOffers makes the node answer on the version 3 certificate protocol with the finalized signed trust-base entries the offers choose. Call it
// before Run.
func (v *Node) SetEntryOffers(o EntryOffers) {
	v.offers = o
	v.subscription.offers = o
	v.subscription.offerSender = v.net.Send
}

// SetQualityDelivery selects the governed route from the pinned deployment
// scope, never from the presence of a sidecar supplied by a response.
func (v *Node) SetQualityDelivery(scope func(types.PartitionID, types.ShardID) bool, lookup func(network.QualityPairKey) ([]byte, error)) {
	v.qualityScope, v.qualityLookup = scope, lookup
	v.subscription.qualityScope, v.subscription.qualityLookup = scope, lookup
	v.subscription.offerSender = v.net.Send
}

func (v *Node) initMetrics(m metric.Meter) (err error) {
	v.execMsgCnt, err = m.Int64Counter("exec.msg.count", metric.WithDescription("Number of messages processed by the node"))
	if err != nil {
		return fmt.Errorf("creating counter for processed messages: %w", err)
	}

	return nil
}

func (v *Node) Run(ctx context.Context) error {
	v.log.InfoContext(ctx, fmt.Sprintf("Starting root node. Addresses=%v; BuildInfo=%s", v.peer.MultiAddresses(), debug.ReadBuildInfo()))
	g, gctx := errgroup.WithContext(ctx)
	// Run root consensus algorithm
	g.Go(func() error { return v.consensusManager.Run(gctx) })
	// Start receiving messages from partition nodes
	g.Go(func() error { return v.partitionMsgLoop(gctx) })
	// Start handling certification responses
	g.Go(func() error { return v.handleConsensus(gctx) })
	err := g.Wait()
	// handleConsensus has returned, so nothing can call subscription.Send any more;
	// drain the sends already in flight rather than leaving them writing to the
	// logger and the meter after Run has reported the node stopped.
	v.subscription.Wait()
	return err
}

func (v *Node) GetPeer() *network.Peer {
	return v.peer
}

// handle messages from partition nodes
func (v *Node) partitionMsgLoop(ctx context.Context) error {
	sweep := time.NewTicker(earlyRequestSweep)
	defer sweep.Stop()
	fallback := time.NewTicker(earlyRequestFallback)
	defer fallback.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-v.early.notify:
			// the committed context of these shards advanced: their held requests are admitted under it
			for _, ref := range v.early.takeReady() {
				v.replayEarly(ctx, ref)
			}
		case <-sweep.C:
			v.early.expire()
		case <-fallback.C:
			// a context that advanced without a certificate reaching this node must not strand a held request until it expires
			for _, ref := range v.early.shardsHeld() {
				v.replayEarly(ctx, ref)
			}
		case msg, ok := <-v.net.ReceivedChannel():
			if !ok {
				return fmt.Errorf("partition channel closed")
			}
			from, _, _ := v.net.TakeOrigin(msg)
			// the network refuses a message that lacks a part or carries an oversized identifier right after decoding; this is the same
			// check for every other network a node is given, before anything reads the message
			if err := network.CheckStructure(msg); err != nil {
				v.log.WarnContext(ctx, fmt.Sprintf("dropping a malformed %T", msg), logger.Error(err))
				continue
			}
			v.log.LogAttrs(ctx, logger.LevelTrace, fmt.Sprintf("received %T", msg), logger.Data(msg))
			if err := v.handlePartitionMsg(ctx, from, msg); err != nil {
				v.log.WarnContext(ctx, fmt.Sprintf("processing %T", msg), logger.Error(err))
			}
		}
	}
}

func (v *Node) handlePartitionMsg(ctx context.Context, from peer.ID, msg any) (rErr error) {
	partitionID, shardID, nodeID := types.PartitionID(0), types.ShardID{}, ""
	ctx, span := v.tracer.Start(ctx, "node.handlePartitionMsg")
	defer func() {
		if rErr != nil {
			span.RecordError(rErr)
			span.SetStatus(codes.Error, rErr.Error())
		}
		msgAttr := attribute.String("msg", fmt.Sprintf("%T", msg))
		attrNode := attribute.String("node.id", nodeID)
		v.execMsgCnt.Add(ctx, 1, observability.Shard(partitionID, shardID, msgAttr, attrNode, observability.ErrStatus(rErr)))
		span.SetAttributes(msgAttr, observability.Partition(partitionID), attrNode)
		span.End()
	}()

	switch mt := msg.(type) {
	case *certification.BlockCertificationRequest:
		partitionID, shardID, nodeID = mt.PartitionID, mt.ShardID, mt.NodeID
		return v.onBlockCertificationRequest(ctx, from, mt)
	case *handshake.Handshake:
		partitionID, shardID, nodeID = mt.PartitionID, mt.ShardID, mt.NodeID
		return v.onHandshake(ctx, from, mt)
	default:
		return fmt.Errorf("unknown message type %T", msg)
	}
}

// lateCertificates is the consensus manager's say on whether a shard certificate may leave the root.
type lateCertificates interface {
	WithholdLateCertificate(context.Context, *certification.CertificationResponse) bool
}

var _ lateCertificates = (*consensus.ConsensusManager)(nil)

func (v *Node) sendResponse(ctx context.Context, nodeID string, cr *certification.CertificationResponse) error {
	ctx, span := v.tracer.Start(ctx, "node.sendResponse")
	defer span.End()

	peerID, err := peer.Decode(nodeID)
	if err != nil {
		return fmt.Errorf("invalid receiver id: %w", err)
	}

	if err := cr.IsValid(); err != nil {
		return fmt.Errorf("invalid certification response: %w", err)
	}
	// every answer to a shard carries the last certificate; one from past the end of its root epoch stays here. A handshake has subscribed the
	// node by now, so it gets the next certificate with the commit that makes it. A refused request subscribes nothing: that node gets it
	// through an earlier subscription or its next handshake.
	if late, ok := v.consensusManager.(lateCertificates); ok && late.WithholdLateCertificate(ctx, cr) {
		return nil
	}
	governed := v.qualityScope != nil && v.qualityScope(cr.Partition, cr.Shard)
	cr, err = prepareResponseQuality(cr, governed, v.qualityLookup)
	if err != nil {
		return err
	}
	if v.offers == nil && !governed {
		// no trust-base entries to attach: the network chooses between the sidecar and the legacy protocol from what the receiver announced
		return v.net.SendCertificationResponse(ctx, cr, peerID)
	}
	msg, sent := withOffers(v.offers, peerID, cr, governed)
	if err := v.net.Send(ctx, msg, peerID); err != nil {
		return err
	}
	if sent != nil {
		sent()
	}
	return nil
}

// sendRejection attaches a status code and diagnostic message to a copy of the
// last-good CertificationResponse (so the submitter can still resync from the
// wrapped UC) and sends it. The shared `last` pointer is NOT mutated — we only
// ever write to a shallow copy.
func (v *Node) sendRejection(ctx context.Context, nodeID string, last *certification.CertificationResponse, status uint32, cause error) error {
	if last == nil {
		return fmt.Errorf("no last CR available to attach to rejection")
	}
	msg := ""
	if cause != nil {
		msg = cause.Error()
		if len(msg) > certification.MaxStatusMessageLen {
			msg = msg[:certification.MaxStatusMessageLen]
		}
	}
	resp := *last
	resp.Status = status
	resp.Message = msg
	return v.sendResponse(ctx, nodeID, &resp)
}

// errNotFromNamedNode refuses to answer a message that names another node than the one that sent it.
var errNotFromNamedNode = errors.New("the message was not sent by the node it names")

// sentBy reports whether the authenticated sender of a message is the node the message names.
func sentBy(from peer.ID, nodeID string) bool {
	id, err := peer.Decode(nodeID)
	return err == nil && from != "" && id == from
}

// refuseRequest answers a refused request with the last certificate, so that its sender can catch up. Only the node the request names gets
// the answer, and only when it sent the request itself: nobody causes answers to another node.
func (v *Node) refuseRequest(ctx context.Context, req *certification.BlockCertificationRequest, origin *heldOrigin, last *certification.CertificationResponse, status uint32, cause error) error {
	if !sentBy(origin.from, req.NodeID) {
		return errNotFromNamedNode
	}
	return v.sendRejection(ctx, req.NodeID, last, status, cause)
}

func (v *Node) onHandshake(ctx context.Context, from peer.ID, req *handshake.Handshake) error {
	ctx, span := v.tracer.Start(ctx, "node.onHandshake")
	defer span.End()
	if profile, ok := v.consensusManager.(interface{ HandoffProfileEnabled() bool }); ok && profile.HandoffProfileEnabled() && req != nil && req.PartitionID == rctypes.ControlPartition {
		return rctypes.ErrControlPartition
	}

	if err := req.IsValid(); err != nil {
		return fmt.Errorf("invalid handshake request: %w", err)
	}
	if !sentBy(from, req.NodeID) {
		return fmt.Errorf("handshake for node %s: %w", req.NodeID, errNotFromNamedNode)
	}
	si, err := v.consensusManager.ShardInfo(req.PartitionID, req.ShardID)
	if err != nil {
		return fmt.Errorf("reading partition %s certificate: %w", req.PartitionID, err)
	}
	// verifies nodeID is part of active validator set
	err = si.Verify(req.NodeID, func(v abcrypto.Verifier) error {
		return nil
	})
	if err != nil {
		return fmt.Errorf("node ID is not in active validator set %s - %s - %s: %w", req.PartitionID, req.ShardID, req.NodeID, err)
	}

	if !v.handshakes.allow(from) {
		return fmt.Errorf("node %s sends handshakes too often", req.NodeID)
	}

	// (Re)subscribe on every handshake. Subscriptions have a bounded response
	// quota (see responsesPerSubscription in subscription.go) which is only
	// refilled by Subscribe; repeat UCs sent to an idle partition consume quota
	// without refilling it, so after ~responsesPerSubscription T2 timeouts the
	// partition would otherwise fall off the subscriber map entirely. The
	// handshake is the partition's only refresh mechanism when it has no
	// BlockCertificationRequests to send, so it must always re-subscribe —
	// not just before the first certified block.
	if v.offers != nil { // a handshake is a (re)connect: the answer carries the relevant entries again
		if id, derr := peer.Decode(req.NodeID); derr == nil {
			v.offers.Reset(id)
		}
	}
	if err := v.subscription.Subscribe(req.PartitionID, req.ShardID, req.NodeID); err != nil {
		return fmt.Errorf("subscribing the sender: %w", err)
	}
	if err = v.sendResponse(ctx, req.NodeID, si.LastCR); err != nil {
		return fmt.Errorf("failed to send response: %w", err)
	}
	return nil
}

/*
onBlockCertificationRequest handles Certification Request from shard nodes.
Shard nodes can only extend the stored/certified state.
*/
func (v *Node) onBlockCertificationRequest(ctx context.Context, from peer.ID, req *certification.BlockCertificationRequest) error {
	return v.admitRequest(ctx, req, &heldOrigin{from: from})
}

// admitRequest is onBlockCertificationRequest; origin is where a near-future request admitted again was first held (origin.replay),
// zero for a request just received.
func (v *Node) admitRequest(ctx context.Context, req *certification.BlockCertificationRequest, origin *heldOrigin) (rErr error) {
	ctx, span := v.tracer.Start(ctx, "node.onBlockCertificationRequest")
	defer span.End()
	if profile, ok := v.consensusManager.(interface{ HandoffProfileEnabled() bool }); ok && profile.HandoffProfileEnabled() && req != nil && req.PartitionID == rctypes.ControlPartition {
		return rctypes.ErrControlPartition
	}

	if req == nil {
		return fmt.Errorf("%w: %w", rctypes.ErrInvalidRequest, certification.ErrBlockCertificationRequestIsNil)
	}
	v.traceRequest(ctx, req, "arrival", slog.Bool("replay", origin.replay))
	defer func() {
		if rErr != nil {
			v.traceRequest(ctx, req, "refused", slog.Bool("replay", origin.replay), logger.Error(rErr))
		}
	}()
	// the installed root epoch before anything is resolved or validated: a request is held, replayed and counted only under it
	snapshot := v.observeEpoch(ctx)
	if origin.replay && origin.epoch != snapshot {
		return fmt.Errorf("%w: held in root epoch %d, root epoch %d is installed", errHeldAcrossActivation, origin.epoch, snapshot)
	}

	if src, ok := v.consensusManager.(RequestViewSource); ok {
		view, enabled, err := src.RequestView(req.PartitionID, req.ShardID)
		if err != nil {
			return fmt.Errorf("resolving the request view of shard %s - %s: %w", req.PartitionID, req.ShardID, err)
		}
		if enabled {
			resolve := func() (requestAdmission, error) {
				view, _, err := src.RequestView(req.PartitionID, req.ShardID)
				if err != nil || view == nil {
					return nil, err
				}
				return view, nil
			}
			return v.collectUnderView(ctx, req, view, resolve, origin, snapshot)
		}
	}

	si, err := v.consensusManager.ShardInfo(req.PartitionID, req.ShardID)
	if err != nil {
		return fmt.Errorf("acquiring shard %s - %s info: %w", req.PartitionID, req.ShardID, err)
	}
	// we got the shard info thus it's a valid partition/shard
	if si.Reference.Known() {
		v.traceRequest(ctx, req, "view", slog.Bool("replay", origin.replay), slog.Uint64("expectedRound", si.TR.Round))
	}
	err = si.ValidRequest(req)
	if err == nil {
		err = si.FreshInRootEpoch(snapshot) // a request that matches the closed epoch's context is refused (#1036)
	}
	if err != nil {
		if legacyNearFuture(si, req) {
			herr := v.holdNearFuture(req, origin, snapshot, nil, si.MemberCount())
			if herr == nil {
				v.traceRequest(ctx, req, "held", slog.Uint64("expectedRound", si.TR.Round))
				v.log.DebugContext(ctx, fmt.Sprintf("holding the request of round %d until the commit of round %d applies", req.IRRound(), si.TR.Round),
					logger.Shard(req.PartitionID, req.ShardID))
				return nil
			}
			err = errors.Join(err, herr)
		}
		err = fmt.Errorf("invalid block certification request: %w", err)
		if se := v.refuseRequest(ctx, req, origin, si.LastCR, certification.CertStatusRequestInvalid, err); se != nil {
			err = errors.Join(err, fmt.Errorf("sending latest cert: %w", se))
		}
		return err
	}

	// Verify ZK proof (if verifier is enabled)
	if err := v.verifyZKProof(ctx, req, zkTarget{partition: si.PartitionID, shard: si.ShardID, epoch: si.IR.Epoch, params: si.PartitionParams}); err != nil {
		v.log.WarnContext(ctx, "ZK proof verification failed - sending last valid UC",
			logger.Error(err),
			logger.Shard(req.PartitionID, req.ShardID))

		// Send last valid UC immediately when proof verification fails so the
		// partition can sync back to the last certified state. The outer
		// response carries CertStatusProofInvalid + the verifier's error so
		// the submitter can distinguish this from a timeout repeat UC.
		if se := v.refuseRequest(ctx, req, origin, si.LastCR, certification.CertStatusProofInvalid, err); se != nil {
			err = errors.Join(err, fmt.Errorf("failed to send last valid UC: %w", se))
		}
		return fmt.Errorf("ZK proof verification failed: %w", err)
	}

	if err := v.fenceReplay(origin, snapshot, nil); err != nil {
		return err
	}
	if err := v.subscription.Subscribe(req.PartitionID, req.ShardID, req.NodeID); err != nil {
		return fmt.Errorf("subscribing the sender: %w", err)
	}
	return v.countRequest(ctx, req, si, false, snapshot)
}

func (v *Node) traceRequest(ctx context.Context, req *certification.BlockCertificationRequest, action string, attrs ...slog.Attr) {
	if !v.log.Enabled(ctx, slog.LevelDebug) {
		return
	}
	fields := []slog.Attr{
		logger.Shard(req.PartitionID, req.ShardID),
		slog.String("receiver", v.receiverID), slog.String("sender", req.NodeID),
		slog.String("action", action), slog.Uint64("requestRound", req.IRRound()),
	}
	if ir := req.InputRecord; ir != nil {
		fields = append(fields, slog.Uint64("requestEpoch", ir.Epoch),
			slog.String("previousHash", fmt.Sprintf("%x", ir.PreviousHash)), slog.String("blockHash", fmt.Sprintf("%x", ir.BlockHash)))
	}
	v.log.LogAttrs(ctx, slog.LevelDebug, "ingress request", append(fields, attrs...)...)
}

func (v *Node) traceRequestView(ctx context.Context, req *certification.BlockCertificationRequest, view requestAdmission, action string, replay bool) {
	if !v.log.Enabled(ctx, slog.LevelDebug) {
		return
	}
	expectedRound := view.ExpectedTR().Round
	v.traceRequest(ctx, req, action, slog.Bool("replay", replay), slog.Uint64("expectedRound", expectedRound))
	if action == "held" {
		v.log.DebugContext(ctx, fmt.Sprintf("holding the request of round %d until the commit of round %d applies", req.IRRound(), expectedRound),
			logger.Shard(req.PartitionID, req.ShardID))
	}
}

// freshInRootEpoch applies the activation freshness rule (storage.ShardInfo.FreshInRootEpoch) to a request a view admitted, on the parent
// certificate the view resolved: the view's own fence covers the continuations it resolves, this one holds whatever the view (#1036). A view
// that does not name its parent's root epoch is judged on the committed ShardInfo; an unknown shard is the view's to refuse.
func (v *Node) freshInRootEpoch(req *certification.BlockCertificationRequest, view requestAdmission, rootEpoch uint64) error {
	if named, ok := view.(interface{ PrevRootEpoch() uint64 }); ok {
		return storage.FreshCertificate(named.PrevRootEpoch(), rootEpoch)
	}
	si, err := v.consensusManager.ShardInfo(req.PartitionID, req.ShardID)
	if err != nil || si == nil {
		return nil
	}
	return si.FreshInRootEpoch(rootEpoch)
}

// legacyNearFuture reports whether a request refused under the committed ShardInfo is the authentic request of the round right after
// the expected one: of this shard, signed by a member, one round ahead (#1032).
func legacyNearFuture(si *storage.ShardInfo, req *certification.BlockCertificationRequest) bool {
	if si == nil || !si.Reference.Known() || req.PartitionID != si.PartitionID || !req.ShardID.Equal(si.ShardID) || req.IRRound() != si.TR.Round+1 {
		return false
	}
	return si.Verify(req.NodeID, func(ver abcrypto.Verifier) error { return req.IsValid(ver) }) == nil
}

// viewChanged reports whether a view resolved again is another view than the first: another key, or another expected record.
func viewChanged(a, b requestAdmission) bool {
	type keyed interface{ ViewKey() []byte }
	if ka, ok := a.(keyed); ok {
		if kb, ok := b.(keyed); ok {
			return !bytes.Equal(ka.ViewKey(), kb.ViewKey())
		}
	}
	ta, tb := a.ExpectedTR(), b.ExpectedTR()
	return ta.Round != tb.Round || ta.Epoch != tb.Epoch
}

// replayEarly admits again, from scratch, the requests held for a shard; one still ahead is held again under its first origin.
//
// A request held under one root authority is never admitted under another (#1032, T6): the shard built it on the certificate of the
// epoch it was held in, and a root activation in between makes it a request of the closed epoch (without the transition the first block
// of the new one carries). The fence is enforced per request against the epoch installed when its admission starts, against the epoch
// and the view that judged it immediately before it is counted (fenceReplay), and once more by the consensus manager, serialized with
// activation, for a quorum it contributes to (IRChangeRequest.RootEpoch). A dropped request costs the shard nothing it can use: it
// builds the new epoch's request on the certificate of the activation.
func (v *Node) replayEarly(ctx context.Context, ref shardRef) {
	for _, e := range v.early.take(ref.partition, ref.shard) {
		origin := e.origin
		origin.replay, origin.reserved = true, e.size
		if err := v.admitRequest(ctx, e.req, &origin); err != nil {
			v.log.DebugContext(ctx, "held near-future request refused", logger.Shard(ref.partition, ref.shard), logger.Error(err))
		}
		if !origin.reheld {
			v.early.release(e)
		}
	}
}

// errHeldAcrossActivation refuses a held request whose origin is not the root authority in force when it would be counted.
var errHeldAcrossActivation = errors.New("held near-future request crosses a root activation")

// holdNearFuture holds an authentic request for the round after the expected one. A new hold takes its origin from the validation that
// judged it: the epoch installed when the admission started (it must still be installed now) and the root authority of the view. A
// re-hold of a replayed request keeps its first origin unchanged and must still match it.
func (v *Node) holdNearFuture(req *certification.BlockCertificationRequest, origin *heldOrigin, snapshot uint64, authority []byte, members int) error {
	if now := v.rootEpoch(); now != snapshot {
		return fmt.Errorf("%w: root epoch %d installed during the validation in epoch %d", errHeldAcrossActivation, now, snapshot)
	}
	origin.members = members
	if origin.replay {
		if err := v.fenceReplay(origin, snapshot, authority); err != nil {
			return err
		}
		return v.early.holdOrigin(req, origin)
	}
	fresh := &heldOrigin{from: origin.from, members: members, deadline: origin.deadline, epoch: snapshot, authority: bytes.Clone(authority)}
	return v.early.holdOrigin(req, fresh)
}

// fenceReplay refuses a replayed request unless the root epoch it was held in is installed now and was installed when its admission
// started, and the view that judged it is of the root authority it was held under. A request just received passes.
func (v *Node) fenceReplay(origin *heldOrigin, snapshot uint64, authority []byte) error {
	if !origin.replay {
		return nil
	}
	if now := v.rootEpoch(); now != origin.epoch || snapshot != origin.epoch {
		return fmt.Errorf("%w: held in root epoch %d, epoch %d installed", errHeldAcrossActivation, origin.epoch, now)
	}
	if origin.authority != nil && !bytes.Equal(origin.authority, authority) {
		return fmt.Errorf("%w: held under root authority %x, judged under %x", errHeldAcrossActivation, origin.authority, authority)
	}
	return nil
}

// viewAuthority is the root authority (epoch and body) of the view that judges a request, or nil when the view does not name one.
func viewAuthority(view requestAdmission) []byte {
	if a, ok := view.(interface{ RootAuthority() []byte }); ok {
		return a.RootAuthority()
	}
	return nil
}

// clearShard clears the shard's counted requests.
func (v *Node) clearShard(ctx context.Context, partition types.PartitionID, shard types.ShardID) {
	v.incomingRequests.Clear(ctx, partition, shard)
}

// observeEpoch is the installed root epoch; when it changed since the last admission, every held request is dropped before anything is
// admitted in the new one. Counted requests need no sweep: every tally is counted under its epoch (epochQuorum), so a tally of the
// previous epoch is retired, never completed, by the first request counted in the new one.
func (v *Node) observeEpoch(_ context.Context) uint64 {
	now := v.rootEpoch()
	v.epochMu.Lock()
	changed := v.seenEpochSet && v.seenEpoch != now
	v.seenEpoch, v.seenEpochSet = now, true
	v.epochMu.Unlock()
	if changed {
		v.early.dropAll()
	}
	return now
}

// revalidateSubscriptions runs when the installed root epoch changed under a running node (the in-process epoch switch, #1086): the
// subscriptions and connections survive the switch, but a subscription is kept only for a node that is still a validator of its shard
// in the successor's committed state, exactly as a handshake admits one. A shard state that cannot be read keeps its subscriptions
// (the delivered certificates are public; nothing is admitted by a subscription).
func (v *Node) revalidateSubscriptions(ctx context.Context) {
	now := v.rootEpoch()
	if !v.subsEpochSet || now == v.subsEpoch {
		v.subsEpoch, v.subsEpochSet = now, true
		return
	}
	v.subsEpoch = now
	dropped := v.subscription.Retain(func(partition types.PartitionID, shard types.ShardID, id peer.ID) bool {
		si, err := v.consensusManager.ShardInfo(partition, shard)
		return err != nil || si.IsMember(id.String())
	})
	v.log.InfoContext(ctx, "root epoch changed in process: shard subscriptions revalidated", "epoch", now, "dropped", dropped)
}

// rootEpoch is the root epoch the consensus manager has installed, or 0 when it does not say.
func (v *Node) rootEpoch() uint64 {
	if m, ok := v.consensusManager.(interface{ InstalledRootEpoch() uint64 }); ok {
		return m.InstalledRootEpoch()
	}
	return 0
}

// signalReplay asks the partition loop to admit the shard's held requests again. The signal is never lost.
func (v *Node) signalReplay(partition types.PartitionID, shard types.ShardID) {
	v.early.markReady(partition, shard)
}

// epochQuorum is a QuorumInfo whose tallies are also keyed by the root epoch they are counted in (#1032): the buffer keys a tally by
// Identity, so requests admitted in different root epochs are never counted together, a tally of another epoch is retired by the next
// request, and a decided tally of another epoch is never redelivered.
type epochQuorum struct {
	QuorumInfo
	epoch uint64
}

func withEpoch(q QuorumInfo, epoch uint64) QuorumInfo {
	if epoch == 0 {
		return q // a manager that installs no root epoch: nothing to key by
	}
	return epochQuorum{QuorumInfo: q, epoch: epoch}
}

func (q epochQuorum) Identity() string {
	return fmt.Sprintf("%s@root-epoch-%d", q.QuorumInfo.Identity(), q.epoch)
}

// RoundTag keeps the wrapped view's shard-round tag (tagOf).
func (q epochQuorum) RoundTag() string { return tagOf(q.QuorumInfo) }

// requestAdmission is what collector admission uses of a resolved request view; *storage.RequestRoundView is the one
// implementation (it is an interface so that the collection-only branch can be driven without a committed successor).
type requestAdmission interface {
	QuorumInfo
	RoundTagged
	ValidRequest(req *certification.BlockCertificationRequest) error
	PDR() (*types.PartitionDescriptionRecord, error)
	ExpectedTR() certification.TechnicalRecord
	CollectionOnly() bool
}

var _ requestAdmission = (*storage.RequestRoundView)(nil)

// collectUnderView is the admission of one request under the authenticated view resolved for it: membership, signature and
// shard continuity (ValidRequest), the proof dispatched from the view's PDR, partition parameters and expected shard epoch,
// and the buffer counted with the view's weights, assignment and shard-round tag. The committed ShardInfo is consulted for
// nothing but the last response a rejection carries. A view resolved before its activation round collects only.
//
// A request refused as stale is judged again under a view resolved anew when the committed parent changed meanwhile (resolve may be
// nil). A request for the round right after the view's expected one, whose sender passed membership and signature, is held (#1032)
// rather than refused: it is admitted from scratch when the committed context advances. held is its first deadline when it is being
// admitted again, else zero.
func (v *Node) collectUnderView(ctx context.Context, req *certification.BlockCertificationRequest, view requestAdmission,
	resolve func() (requestAdmission, error), origin *heldOrigin, snapshot uint64) error {
	lastCR := func() *certification.CertificationResponse {
		if si, err := v.consensusManager.ShardInfo(req.PartitionID, req.ShardID); err == nil && si != nil {
			return si.LastCR
		}
		return nil
	}
	v.traceRequestView(ctx, req, view, "view", origin.replay)
	err := view.ValidRequest(req)
	if err != nil && resolve != nil {
		// the parent may have been committed, or an activation installed, during the resolution: a context-dependent refusal (stale
		// continuity, membership, key) is final only under the view in force now
		if again, rerr := resolve(); rerr == nil && again != nil && viewChanged(view, again) {
			view = again
			v.traceRequestView(ctx, req, view, "view refreshed", origin.replay)
			err = view.ValidRequest(req)
		}
	}
	if err == nil {
		err = v.freshInRootEpoch(req, view, snapshot) // whatever view admitted it (#1036)
	}
	if err != nil && errors.Is(err, storage.ErrStaleRequestContext) && req.IRRound() == view.ExpectedTR().Round+1 {
		// ValidRequest compares the round only after membership, signature and shard passed under this view: the request is
		// authentic and exactly one round ahead. It is counted for nothing until it is admitted under the committed context.
		herr := v.holdNearFuture(req, origin, snapshot, viewAuthority(view), view.MemberCount())
		if herr == nil {
			v.traceRequestView(ctx, req, view, "held", origin.replay)
			return nil
		}
		err = errors.Join(err, herr)
	}
	if err != nil {
		err = fmt.Errorf("invalid block certification request: %w", err)
		if se := v.refuseRequest(ctx, req, origin, lastCR(), certification.CertStatusRequestInvalid, err); se != nil {
			err = errors.Join(err, fmt.Errorf("sending latest cert: %w", se))
		}
		return err
	}
	pdr, err := view.PDR()
	if err != nil {
		return fmt.Errorf("the PDR of the request view: %w", err)
	}
	target := zkTarget{partition: req.PartitionID, shard: req.ShardID, epoch: view.ExpectedTR().Epoch, params: pdr.GetPartitionParams(), viewed: true}
	if err := v.verifyZKProof(ctx, req, target); err != nil {
		v.log.WarnContext(ctx, "ZK proof verification failed - sending last valid UC", logger.Error(err), logger.Shard(req.PartitionID, req.ShardID))
		if se := v.refuseRequest(ctx, req, origin, lastCR(), certification.CertStatusProofInvalid, err); se != nil {
			err = errors.Join(err, fmt.Errorf("failed to send last valid UC: %w", se))
		}
		return fmt.Errorf("ZK proof verification failed: %w", err)
	}
	// the fence is checked against the view that judged the request, after everything else, immediately before it is counted
	if err := v.fenceReplay(origin, snapshot, viewAuthority(view)); err != nil {
		return err
	}
	if err := v.subscription.Subscribe(req.PartitionID, req.ShardID, req.NodeID); err != nil {
		return fmt.Errorf("subscribing the sender: %w", err)
	}
	return v.countRequest(ctx, req, view, view.CollectionOnly(), snapshot)
}

// countRequest counts an admitted request under tb and asks for certification when a quorum, or the impossibility of one, is
// reached. A collection-only view never certifies: a decisive outcome clears the shard's buffer, so that the requests sent again
// from the activation round on are counted under the view then in force, never dropped as already decided.
// redeliverMinInterval bounds, per shard, how often a repeated request hands its decided outcome to the consensus manager again.
var redeliverMinInterval = 2 * time.Second

// epoch is the root epoch the request was admitted in. The tally is counted under it (epochQuorum): requests of different epochs are never
// one tally, and the epoch every proof is handed over with is the one its requests were counted in, bound to the proof by the tally that
// produced it, not looked up afterwards from state a concurrent Clear can change. The consensus manager refuses the proof under any other
// installed epoch (and a zero one).
func (v *Node) countRequest(ctx context.Context, req *certification.BlockCertificationRequest, view QuorumInfo, collectionOnly bool, epoch uint64) (rErr error) {
	tb := withEpoch(view, epoch)
	// requests counted for an earlier shard round, anchor or assignment are retired, never counted again
	v.incomingRequests.Retire(req.PartitionID, req.ShardID, tb)
	// check if consensus is already achieved
	if res := v.incomingRequests.IsConsensusReceived(req.PartitionID, req.ShardID, tb); res != QuorumInProgress {
		if !collectionOnly {
			if status, requests, again := v.incomingRequests.Redeliver(req, tb, redeliverMinInterval); again {
				v.traceRequest(ctx, req, "redeliver", slog.String("result", status.String()))
				// the node repeats, byte for byte, the request whose outcome was decided but is not certified yet: the first hand-over to
				// the leader may have been lost (#665). Hand it over again; the leader's buffer ignores a duplicate.
				reason := consensus.Quorum
				if status == QuorumNotPossible {
					reason = consensus.QuorumNotPossible
				}
				v.log.DebugContext(ctx, fmt.Sprintf("partition %s repeated request of a decided, uncertified outcome (%s), handing it over again", req.PartitionID, status),
					logger.Shard(req.PartitionID, req.ShardID))
				return v.consensusManager.RequestCertification(ctx, consensus.IRChangeRequest{
					Partition: req.PartitionID, Shard: req.ShardID, Reason: reason, Requests: requests, RootEpoch: epoch})
			}
		}
		v.traceRequest(ctx, req, "already decided", slog.String("result", res.String()))
		v.log.DebugContext(ctx, fmt.Sprintf("dropping stale block certification request (%s) for partition %s", res, req.PartitionID), logger.Shard(req.PartitionID, req.ShardID))
		return
	}
	// store the new request and see if quorum is now achieved
	res, requests, err := v.incomingRequests.Add(ctx, req, tb)
	if err != nil {
		return fmt.Errorf("storing request: %w", err)
	}
	v.traceRequest(ctx, req, "counted", slog.String("result", res.String()))
	if v.afterCount != nil {
		v.afterCount() // tests: what may run concurrently between the count and the hand-over
	}
	if collectionOnly && res != QuorumInProgress {
		v.log.DebugContext(ctx, "collection-only view: the outcome is not certified before the activation round", logger.Shard(req.PartitionID, req.ShardID))
		v.clearShard(ctx, req.PartitionID, req.ShardID)
		return nil
	}
	var reason consensus.CertReqReason
	switch res {
	case QuorumAchieved:
		if v.log.Enabled(ctx, slog.LevelDebug) {
			requestNodeIDs := make([]string, len(requests))
			for i, request := range requests {
				requestNodeIDs[i] = request.NodeID
			}
			weights, matching := requestWeightEvidence(tb, requests)
			v.log.DebugContext(ctx, fmt.Sprintf("partition %s reached consensus, new InputHash: %X", req.PartitionID, requests[0].InputRecord.Hash),
				logger.Shard(req.PartitionID, req.ShardID), slog.Uint64("requestRound", requests[0].InputRecord.RoundNumber),
				slog.Any("requestNodeIDs", requestNodeIDs), slog.Any("requestWeights", weights), slog.Uint64("matchingWeight", matching),
				slog.Uint64("threshold", tb.Threshold()), slog.Uint64("totalWeight", tb.TotalWeight()))
		}
		reason = consensus.Quorum
	case QuorumNotPossible:
		v.log.DebugContext(ctx, fmt.Sprintf("partition %s consensus not possible, repeat UC", req.PartitionID), logger.Shard(req.PartitionID, req.ShardID))
		reason = consensus.QuorumNotPossible
	case QuorumInProgress:
		v.log.DebugContext(ctx, fmt.Sprintf("partition %s quorum not yet reached, but possible in the future", req.PartitionID), logger.Shard(req.PartitionID, req.ShardID))
		return nil
	}

	if err = v.consensusManager.RequestCertification(ctx,
		consensus.IRChangeRequest{
			Partition: req.PartitionID,
			Shard:     req.ShardID,
			Reason:    reason,
			Requests:  requests,
			RootEpoch: epoch,
		}); err != nil {
		v.clearShard(ctx, req.PartitionID, req.ShardID)
		return fmt.Errorf("requesting certification: %w", err)
	}
	return nil
}

// requestWeightEvidence is the weight each counted request carries under the view that counted it, in request order, and their sum: the
// evidence that a shard quorum was reached by weight (a heavy signer alone, or many light ones), logged beside the node ids.
func requestWeightEvidence(tb rctypes.RequestWeights, requests []*certification.BlockCertificationRequest) (weights []uint64, matching uint64) {
	weights = make([]uint64, len(requests))
	for i, r := range requests {
		w, err := tb.SignerWeight(r.NodeID)
		if err != nil {
			continue // not a member under this view: it carries no weight
		}
		weights[i] = w
		matching += w
	}
	return weights, matching
}

// handleConsensus - receives consensus results and delivers certificates to subscribers
func (v *Node) handleConsensus(ctx context.Context) error {
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case cr, ok := <-v.consensusManager.CertificationResult():
			if !ok {
				return fmt.Errorf("consensus channel closed")
			}
			if v.log.Enabled(ctx, slog.LevelDebug) {
				v.log.LogAttrs(ctx, slog.LevelDebug, "ingress context advanced", logger.Shard(cr.Partition, cr.Shard),
					slog.String("receiver", v.receiverID), slog.Uint64("expectedRound", cr.Technical.Round),
					slog.Uint64("rootRound", cr.UC.GetRootRoundNumber()), slog.String("leader", cr.Technical.Leader))
			}
			v.revalidateSubscriptions(ctx)
			v.subscription.Send(ctx, cr)
			v.clearShard(ctx, cr.Partition, cr.Shard)
			// the committed context of the shard advanced: requests held for the round after it are admitted again
			v.signalReplay(cr.Partition, cr.Shard)
		}
	}
}

// zkTarget is where the proof registry takes its verifier from: the legacy path names the committed ShardInfo's identity,
// epoch and parameters, the view-aware path the resolved view's PDR and expected shard epoch.
type zkTarget struct {
	partition types.PartitionID
	shard     types.ShardID
	epoch     uint64
	params    map[string]string
	viewed    bool
}

// verifyZKProof verifies the ZK proof in the block certification request
func (v *Node) verifyZKProof(ctx context.Context, req *certification.BlockCertificationRequest, target zkTarget) error {
	ir := req.InputRecord
	if ir == nil {
		return fmt.Errorf("input record is nil")
	}

	// Get verifier for this partition's configuration
	// under a view the proof is checked for the view's shard epoch and no other: the request's own epoch is only ever compared
	// with it, never used to select the verifier
	if target.viewed && ir.Epoch != target.epoch {
		return fmt.Errorf("proof for shard epoch %d, the view's is %d: %w", ir.Epoch, target.epoch, storage.ErrStaleRequestContext)
	}
	proofTarget := zkverifier.Target{Partition: target.partition, Shard: target.shard, Epoch: target.epoch, Params: target.params}
	start := time.Now()
	res, verifyErr := v.zkRegistry.VerifyRequest(req, proofTarget)
	elapsed := time.Since(start)
	proofSize := len(req.ZkProof)
	proofType := string(res.ProofType)

	switch {
	case res.Outcome == zkverifier.SkippedSync:
		v.log.DebugContext(ctx, "Skipping ZK proof verification for sync UC", logger.Shard(req.PartitionID, req.ShardID))
	case res.Outcome == zkverifier.SkippedGenesis:
		v.log.InfoContext(ctx, "Skipping ZK proof verification for genesis block", logger.Shard(req.PartitionID, req.ShardID))
	case res.Outcome == zkverifier.Verified || (res.ProofType != "" && verifyErr != nil):
		// the proof was checked: the line the lanes count (scripts/f8-mixed-lane.sh), with the verifier's type and the proof's size
		v.log.DebugContext(ctx, "Verifying ZK proof",
			logger.Shard(req.PartitionID, req.ShardID),
			slog.String("verifier_type", proofType),
			slog.Int("proof_size", proofSize),
			slog.Uint64("round", ir.RoundNumber))
	}
	if verifyErr != nil {
		v.log.WarnContext(ctx, "ZK proof verification failed",
			logger.Shard(req.PartitionID, req.ShardID),
			slog.String("verifier_type", proofType),
			slog.Int("proof_size", proofSize),
			slog.Duration("verification_time", elapsed),
			slog.Uint64("round", ir.RoundNumber),
			logger.Error(verifyErr))
		return verifyErr
	}
	if res.Outcome == zkverifier.Verified {
		v.log.InfoContext(ctx, "ZK proof verified successfully",
			logger.Shard(req.PartitionID, req.ShardID),
			slog.String("verifier_type", proofType),
			slog.Int("proof_size", proofSize),
			slog.Uint64("num_leaves", req.BlockSize),
			slog.Duration("verification_time", elapsed),
			slog.Uint64("round", ir.RoundNumber))
	}
	return nil
}
