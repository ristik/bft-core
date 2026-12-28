package network

import (
	"fmt"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"

	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/network/protocol/handshake"
)

const (
	ProtocolHandshake           = "/ab/handshake/0.0.1"
	ProtocolBlockCertification  = "/ab/block-certification/0.0.1"
	ProtocolUnicityCertificates = "/ab/certificates/0.0.1"
	// ProtocolUnicityCertificatesV2 carries certification.CertificationResponseV2.
	ProtocolUnicityCertificatesV2 = "/ab/certificates/0.0.2"
	// ProtocolUnicityCertificatesV3 carries certification.CertificationResponseV3: the response, the optional partition view and the signed trust-base
	// entries a deployment publishes. It is a separate protocol and an explicit version, so no consumer ever infers the format from an array length. A
	// deployment that publishes entries sends only this one to its UTB peers (no silent fallback to a format that would lose the entries or the status).
	ProtocolUnicityCertificatesV3 = "/ab/certificates/0.0.3"
	ProtocolUnicityCertificatesV4 = "/ab/certificates/0.0.4"
)

/*
Logger (log) is assumed to already have node_id attribute added, won't be added by NW component!
*/
// What may wait at a root, in bytes that have arrived. Every shard validator has places of its own, so the total follows the number of
// validators; all other hosts share a small part of theirs. A place is never charged less than the least size, which bounds the messages.
const (
	// requestBytesPerValidator holds the requests of a validator, proofs included, unless a proof is very large: 8 of 1 MiB.
	requestBytesPerValidator = 8 << 20
	// requestBytesShared is what the validators' larger requests share. No validator takes all of it (NewSharedBudget).
	requestBytesShared = 4 * certification.MaxBlockCertificationRequestFrame
	requestMinCharge   = 1 << 20
	// requestBytesOthers is for hosts this root does not know as validators, 128 messages: a root can be behind with an assignment.
	requestBytesOthers     = 8 << 20
	requestMinChargeOthers = 64 << 10
	// a validator has 4 handshakes waiting at most, all other hosts together 64
	handshakesPerValidator = 4
	handshakesOthers       = 64
	// rootReceiveQueue is more than all these places for a thousand validators: the queue itself is not the limit
	rootReceiveQueue = 16 << 10
)

// SetShardValidators names the hosts with places of their own on a root's network (NewLibP2PRootChainNetwork): the validators of the
// shards, those of the next assignment included. It is asked for every frame, so it must be cheap and safe for concurrent use.
func (n *LibP2PNetwork) SetShardValidators(known func(peer.ID) bool) { n.shardValidators.Store(&known) }

func (n *LibP2PNetwork) isShardValidator(id peer.ID) bool {
	f := n.shardValidators.Load()
	return f != nil && (*f)(id)
}

// leastCharge is NewSharedBudget with a least size of a message.
func leastCharge(shared, own, least int64) *IngressBudget {
	b := NewSharedBudget(shared, own)
	b.minCharge = least
	return b
}

func NewLibP2PRootChainNetwork(self *Peer, capacity uint, sendCertificateTimeout time.Duration, obs Observability) (*LibP2PNetwork, error) {
	n, err := NewLibP2PNetwork(self, max(capacity, rootReceiveQueue), obs)
	if err != nil {
		return nil, err
	}
	n.TrackOrigins() // the root node answers the host that sent a message

	sendProtocolDescriptions := []SendProtocolDescription{
		{ProtocolID: ProtocolUnicityCertificates, Timeout: sendCertificateTimeout, MsgType: certification.CertificationResponse{}},
		{ProtocolID: ProtocolUnicityCertificatesV3, Timeout: sendCertificateTimeout, MsgType: certification.CertificationResponseV3{}},
		{ProtocolID: ProtocolUnicityCertificatesV4, Timeout: sendCertificateTimeout, MsgType: certification.CertificationResponseV4{}},
	}
	if err = n.RegisterSendProtocols(sendProtocolDescriptions); err != nil {
		return nil, fmt.Errorf("registering send protocols: %w", err)
	}

	receiveProtocolDescriptions := []ReceiveProtocolDescription{
		{
			ProtocolID:   ProtocolBlockCertification,
			TypeFn:       func() any { return &certification.BlockCertificationRequest{} },
			MaxFrameSize: certification.MaxBlockCertificationRequestFrame,
			Ingress:      leastCharge(requestBytesShared, requestBytesPerValidator, requestMinCharge),
			Known:        n.isShardValidator,
			IngressOther: leastCharge(requestBytesOthers, 0, requestMinChargeOthers),
			PacePeer:     n.isShardValidator,
			Grace:        rootProposalGrace,
			MinRate:      rootProposalMinRate,
			ReadLimit:    func() time.Duration { return defaultRoundTimeout },
		},
		{
			ProtocolID:   ProtocolHandshake,
			TypeFn:       func() any { return &handshake.Handshake{} },
			MaxFrameSize: handshake.MaxHandshakeFrame,
			Ingress:      leastCharge(0, handshakesPerValidator*handshake.MaxHandshakeFrame, handshake.MaxHandshakeFrame),
			Known:        n.isShardValidator,
			IngressOther: leastCharge(handshakesOthers*handshake.MaxHandshakeFrame, 0, handshake.MaxHandshakeFrame),
		},
	}
	if err = n.RegisterReceiveProtocols(receiveProtocolDescriptions); err != nil {
		return nil, fmt.Errorf("registering receive protocols: %w", err)
	}

	return n, nil
}
