package network

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"

	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/network/protocol/handshake"
)

// DefaultShardNetworkOptions are sane defaults for a shard node talking to
// root nodes on a local or well-connected network. Raise the timeouts for
// wide-area deployments.
var DefaultShardNetworkOptions = ShardNetworkOptions{
	ReceivedChannelCapacity:   10_000, // more than the places of a third of 100 roots (certificateBytesPerRoot): the queue itself is never the limit
	BlockCertificationTimeout: 300 * time.Millisecond,
	BlockCertificationMaxTime: defaultRoundTimeout,
	HandshakeTimeout:          300 * time.Millisecond,
}

type ShardNetworkOptions struct {
	ReceivedChannelCapacity   uint
	BlockCertificationTimeout time.Duration
	// BlockCertificationMaxTime, when set, gives a certification request the time its size needs on top of BlockCertificationTimeout, up
	// to this in all. Zero keeps the fixed timeout.
	BlockCertificationMaxTime time.Duration
	HandshakeTimeout          time.Duration
}

// ShardNetwork is the shard-side counterpart of NewLibP2PRootChainNetwork: it
// sends BlockCertificationRequest and Handshake messages to root nodes and
// receives CertificationResponse messages back.
//
// Ported from aggregator-go/internal/bft/network.go — that file registered
// the same three protocols by hand for the aggregator's own client. This
// makes the registration reusable by any shard node.
//
// Whoever reads ReceivedChannel calls Delivered for each message it has taken over: until then the message counts against its sender.
type ShardNetwork struct {
	*LibP2PNetwork
	asked askedPeers
}

const (
	// certificateBytesPerRoot is what may wait from one root this node asked, whatever others send: three of the largest messages, or 64
	// of the usual size. A root sends two for each request.
	certificateBytesPerRoot = 4 << 20
	// certificateBytesShared is what may wait from all other hosts together, and beyond a root's own bytes. No host takes all of it
	// (NewSharedBudget): a root this node does not know yet is still heard.
	certificateBytesShared = 8 << 20
	certificateMinCharge   = 64 << 10
	// askedFor is how long a root counts as asked after a message to it. A node that waits for a certificate asks again far sooner.
	askedFor = 10 * time.Minute
)

// askedPeers are the hosts this node sent a handshake or a certification request to lately. A root sends certificates only to nodes that
// asked it, and a node asks the roots of the trust base it is at, so these are the roots it can expect certificates from: also while it
// catches up from an old trust base, and from the first request after a switch to entirely new roots.
type askedPeers struct {
	mu    sync.Mutex
	until map[peer.ID]time.Time
}

func (a *askedPeers) add(ids []peer.ID, now time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for id, t := range a.until {
		if now.After(t) {
			delete(a.until, id)
		}
	}
	if a.until == nil {
		a.until = make(map[peer.ID]time.Time)
	}
	for _, id := range ids {
		a.until[id] = now.Add(askedFor)
	}
}

func (a *askedPeers) known(id peer.ID, now time.Time) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	t, ok := a.until[id]
	return ok && !now.After(t)
}

// Send is LibP2PNetwork.Send, and gives the receivers' answers their own places in the receive queue.
func (n *ShardNetwork) Send(ctx context.Context, msg any, receivers ...peer.ID) error {
	n.asked.add(receivers, time.Now())
	return n.LibP2PNetwork.Send(ctx, msg, receivers...)
}

func NewShardNetwork(self *Peer, obs Observability, opts ShardNetworkOptions) (*ShardNetwork, error) {
	base, err := NewLibP2PNetwork(self, opts.ReceivedChannelCapacity, obs)
	if err != nil {
		return nil, fmt.Errorf("creating libp2p network: %w", err)
	}

	n := &ShardNetwork{LibP2PNetwork: base}

	request := SendProtocolDescription{
		ProtocolID: ProtocolBlockCertification,
		Timeout:    opts.BlockCertificationTimeout,
		MsgType:    certification.BlockCertificationRequest{},
		OnlyLatest: true,
	}
	if opts.BlockCertificationMaxTime > 0 {
		request.MinRate, request.MaxTime = rootProposalMinRate, func() time.Duration { return opts.BlockCertificationMaxTime }
	}
	sendProtocols := []SendProtocolDescription{
		request,
		{
			ProtocolID: ProtocolHandshake,
			Timeout:    opts.HandshakeTimeout,
			MsgType:    handshake.Handshake{},
		},
	}
	if err := n.RegisterSendProtocols(sendProtocols); err != nil {
		return nil, fmt.Errorf("registering send protocols: %w", err)
	}

	budget := newSenderBudget(func(id peer.ID) bool { return n.asked.known(id, time.Now()) }, certificateBytesPerRoot, certificateBytesShared, certificateMinCharge)
	receiveProtocols := shardReceiveProtocols()
	for i := range receiveProtocols {
		receiveProtocols[i].Ingress = budget
	}
	if err := n.RegisterReceiveProtocols(receiveProtocols); err != nil {
		return nil, fmt.Errorf("registering receive protocols: %w", err)
	}

	return n, nil
}

// shardReceiveProtocols are the certification response protocols a shard receives. V1, V2 and V3 frames are bounded by their declared payload limits, checked
// against the announced length before anything is allocated (V1 is derived from V2's, see MaxCertificationResponseV1Frame).
func shardReceiveProtocols() []ReceiveProtocolDescription {
	return []ReceiveProtocolDescription{
		{
			ProtocolID:   ProtocolUnicityCertificates,
			TypeFn:       func() any { return &certification.CertificationResponse{} },
			MaxFrameSize: certification.MaxCertificationResponseV1Frame,
		},
		{
			ProtocolID:   ProtocolUnicityCertificatesV2,
			TypeFn:       func() any { return &certification.CertificationResponseV2{} },
			MaxFrameSize: certification.MaxCertificationResponseV2Frame,
		},
		{
			ProtocolID:   ProtocolUnicityCertificatesV3,
			TypeFn:       func() any { return &certification.CertificationResponseV3{} },
			MaxFrameSize: certification.MaxCertificationResponseV3Frame,
		},
		{
			ProtocolID:   ProtocolUnicityCertificatesV4,
			TypeFn:       func() any { return &certification.CertificationResponseV4{} },
			MaxFrameSize: certification.MaxCertificationResponseV4Frame,
		},
	}
}
