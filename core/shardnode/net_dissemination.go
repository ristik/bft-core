package shardnode

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"slices"
	"sync"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"

	"github.com/unicitynetwork/bft-core/core/network"
)

// ProtocolShardPayload is the shard's own validator-to-validator gossip
// protocol — separate from every root-chain-facing protocol in
// network/root_chain_network.go, since this traffic never touches the root
// chain at all.
const ProtocolShardPayload = "/unicity/shard-payload/1.0.0"

// disseminatedBlock is the wire message NetDisseminator sends: a CBOR
// toarray struct, matching bft-core's own protocol convention (see
// network/protocol/certification for the pattern this follows) rather than
// inventing a different wire format for shard-internal traffic.
type disseminatedBlock struct {
	_          struct{} `cbor:",toarray"`
	Round      uint64
	Number     uint64
	Hash       []byte
	StateRoot  []byte
	ParentHash []byte
	Raw        []byte
	BlockSize  uint64
	StateSize  uint64
}

const (
	// Allow the same transfer rate as a root state response, within the follower's maximum wait.
	shardPayloadRate  = network.RootStateMinRate
	shardPayloadGrace = 2 * time.Second
	// maxShardPayloadFrame bounds one block message: the largest body and the fields around it.
	maxShardPayloadFrame = MaxBlockBytes + 4<<10
	// shardPayloadPerPeer bounds what one validator may have in transit to this node, and separately what is kept of its blocks: two of
	// the largest. There is no common limit, so no validator can use up another's part.
	shardPayloadPerPeer = 2 * maxShardPayloadFrame
	// shardPayloadRoundsAhead is how far ahead of this node's round a block may be: a leader can be a few rounds ahead of a follower.
	shardPayloadRoundsAhead = 64
)

// NetDisseminator is the multi-validator Disseminator: the leader's Publish
// sends to every other validator over libp2p; every non-leader's Await
// waits for the block of its round's leader until Run — which must be
// started separately and kept running for the node's lifetime — delivers it.
//
// Blocks are accepted from the shard's validators only and kept by their
// authenticated sender, at most one per sender and round. Await looks at the
// leader's alone, so what another validator sends is never used and never
// takes the place of the leader's block. As with every Disseminator, one round
// is served at a time: waiting for or publishing a round ends the ones before.
//
// It shares an underlying network.Peer (libp2p host) with BFTClient's own
// root-chain connection but registers its own protocol on its own
// LibP2PNetwork instance, so shard-internal gossip and root-chain traffic
// never share a receive channel — see NewNetDisseminator.
type NetDisseminator struct {
	net   *network.LibP2PNetwork
	log   *slog.Logger
	peers PeerLister // the shard's other validators, excluding this node, as of each publish

	mu sync.Mutex
	// kept are the blocks received and not taken yet, by sender (its node ID) and round
	kept map[string]map[uint64]Block
	// current is the round this node last awaited or published, zero before the first: older rounds are finished
	current uint64
	// arrived is closed and replaced whenever a block is kept, and closed for good by Close
	arrived chan struct{}
	closed  bool
}

// NewNetDisseminator registers ProtocolShardPayload on p (the same peer
// BFTClient uses for the root-chain connection — libp2p hosts support
// multiple protocols on one connection) and returns a Disseminator that
// sends to exactly peers. peers should be every other validator in the
// shard's validator set, resolved from their node IDs — never including
// this node's own ID.
func NewNetDisseminator(p *network.Peer, obs network.Observability, peers []peer.ID) (*NetDisseminator, error) {
	return NewNetDisseminatorFrom(p, obs, StaticPeers(peers))
}

// PeerLister is the shard's other validators at the moment it is asked.
type PeerLister interface{ Peers() []peer.ID }

// StaticPeers is a fixed peer list (a deployment that follows no assignment).
type StaticPeers []peer.ID

func (s StaticPeers) Peers() []peer.ID { return []peer.ID(s) }

// NewNetDisseminatorFrom is NewNetDisseminator for a recipient set that follows the verified, installed assignment: every publish
// addresses the validators the source names then, not the ones the genesis configuration named.
func NewNetDisseminatorFrom(p *network.Peer, obs network.Observability, peers PeerLister) (*NetDisseminator, error) {
	net, err := network.NewLibP2PNetwork(p, 100, obs)
	if err != nil {
		return nil, fmt.Errorf("shardnode: creating dissemination network: %w", err)
	}

	if err := net.RegisterSendProtocols([]network.SendProtocolDescription{
		{
			ProtocolID: ProtocolShardPayload, MsgType: disseminatedBlock{},
			MaxFrameSize: maxShardPayloadFrame,
			Timeout:      shardPayloadGrace, MinRate: shardPayloadRate,
			MaxTime: func() time.Duration { return DefaultAwaitTimeout },
			Retries: 1, OnlyLatest: true,
		},
	}); err != nil {
		return nil, fmt.Errorf("shardnode: registering dissemination send protocol: %w", err)
	}
	net.TrackOrigins()
	admits := admitsShardPeer(peers)
	if err := net.RegisterReceiveProtocols([]network.ReceiveProtocolDescription{{
		ProtocolID:     ProtocolShardPayload,
		TypeFn:         func() any { return &disseminatedBlock{} },
		AdmitPeer:      admits,
		RevalidatePeer: admits,
		MaxFrameSize:   maxShardPayloadFrame,
		Grace:          shardPayloadGrace,
		MinRate:        shardPayloadRate,
		ReadLimit:      func() time.Duration { return DefaultAwaitTimeout },
		OneFrame:       true,
		FrameDeadline:  true,
		Ingress:        network.NewIngressBudget(math.MaxInt64, shardPayloadPerPeer),
	}}); err != nil {
		return nil, fmt.Errorf("shardnode: registering dissemination receive protocol: %w", err)
	}

	return &NetDisseminator{net: net, log: obs.Logger(), peers: peers, kept: make(map[string]map[uint64]Block), arrived: make(chan struct{})}, nil
}

// admitsShardPeer decides whose blocks are received, asked for every message: the validators of the installed assignment and of the
// staged next one where the source knows them (ActivePeers.Allowed), so that a joiner that leads before this node has installed its
// assignment is heard; otherwise the listed peers.
func admitsShardPeer(peers PeerLister) func(peer.ID) bool {
	if a, ok := peers.(interface{ Allowed(peer.ID) bool }); ok {
		return a.Allowed
	}
	return func(id peer.ID) bool { return slices.Contains(peers.Peers(), id) }
}

// Run keeps incoming blocks for the Await call of their round, until ctx is done. Must run for the lifetime of
// the node — wire it into the same errgroup as BFTClient.Run (see node.go).
func (d *NetDisseminator) Run(ctx context.Context) error {
	received := d.net.ReceivedChannel()
	for {
		select {
		case <-ctx.Done():
			d.Close()
			d.net.Close()
			return ctx.Err()
		case msg, ok := <-received:
			if !ok {
				return errors.New("shardnode: dissemination network channel closed")
			}
			from, size, known := d.net.TakeOrigin(msg)
			db, ok := msg.(*disseminatedBlock)
			if !ok || !known {
				continue // not this protocol's message type, or this node's own message; ignore rather than fail the whole loop
			}
			if len(db.Raw) > MaxBlockBytes {
				d.net.RefuseSize(ProtocolShardPayload, from, fmt.Sprintf("a block of %d bytes", len(db.Raw)))
				continue
			}
			kept := d.deliver(from.String(), db)
			if d.log.Enabled(ctx, slog.LevelDebug) {
				d.log.DebugContext(ctx, "shard payload received", "from", from.String(), "round", db.Round,
					"blockHash", hex.EncodeToString(db.Hash), "bytes", size, "kept", kept)
			}
		}
	}
}

// deliver keeps the sender's block for Await, unless its round is finished or too far ahead. A later block of the same
// sender for the round replaces the one before: a leader that starts the round again may have built a new one.
func (d *NetDisseminator) deliver(from string, db *disseminatedBlock) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed || !d.openLocked(db.Round) {
		return false
	}
	rounds := d.kept[from]
	if rounds == nil {
		rounds = make(map[uint64]Block)
		d.kept[from] = rounds
	}
	rounds[db.Round] = Block{
		Number:     db.Number,
		Hash:       db.Hash,
		StateRoot:  db.StateRoot,
		ParentHash: db.ParentHash,
		Raw:        db.Raw,
		BlockSize:  db.BlockSize,
		StateSize:  db.StateSize,
	}
	// the sender's own oldest rounds make room, so a node that has not asked for a block for a while still has the latest ones
	for len(rounds) > shardPayloadRoundsAhead || keptBytes(rounds) > shardPayloadPerPeer {
		oldest := db.Round
		for round := range rounds {
			oldest = min(oldest, round)
		}
		delete(rounds, oldest)
	}
	if len(rounds) == 0 {
		delete(d.kept, from)
	}
	close(d.arrived)
	d.arrived = make(chan struct{})
	_, kept := rounds[db.Round]
	return kept
}

// openLocked reports whether a block of the round may still be needed. Before the first round this node takes part in, any may be.
func (d *NetDisseminator) openLocked(round uint64) bool {
	return d.current == 0 || (round >= d.current && round-d.current <= shardPayloadRoundsAhead)
}

func keptBytes(rounds map[uint64]Block) (n int) {
	for _, b := range rounds {
		n += len(b.Raw) + len(b.Hash) + len(b.StateRoot) + len(b.ParentHash)
	}
	return n
}

// enterLocked makes round this node's current one and drops what is kept for rounds that are not open any more.
func (d *NetDisseminator) enterLocked(round uint64) {
	if d.current == round {
		return
	}
	d.current = round
	for from, rounds := range d.kept {
		for r := range rounds {
			if !d.openLocked(r) {
				delete(rounds, r)
			}
		}
		if len(rounds) == 0 {
			delete(d.kept, from)
		}
	}
}

func (d *NetDisseminator) Publish(ctx context.Context, round uint64, b Block) error {
	d.mu.Lock()
	d.enterLocked(round)
	d.mu.Unlock()
	peers := d.peers.Peers()
	if len(peers) == 0 {
		return nil // single-validator shard: nothing to disseminate to
	}
	msg := &disseminatedBlock{
		Round:      round,
		Number:     b.Number,
		Hash:       b.Hash,
		StateRoot:  b.StateRoot,
		ParentHash: b.ParentHash,
		Raw:        b.Raw,
		BlockSize:  b.BlockSize,
		StateSize:  b.StateSize,
	}
	ctx = network.WithSendOrder(ctx, round)
	ctx = network.WithSendLog(ctx, slog.Uint64("round", round), slog.String("blockHash", hex.EncodeToString(b.Hash)))
	return d.net.Send(ctx, msg, peers...)
}

func (d *NetDisseminator) Await(ctx context.Context, round uint64, leader string) (Block, error) {
	for {
		d.mu.Lock()
		if d.closed {
			d.mu.Unlock()
			return Block{}, ErrDisseminationClosed
		}
		d.enterLocked(round)
		b, ok := d.kept[leader][round]
		if ok {
			if delete(d.kept[leader], round); len(d.kept[leader]) == 0 {
				delete(d.kept, leader)
			}
		}
		arrived := d.arrived
		d.mu.Unlock()
		if ok {
			return b, nil
		}

		select {
		case <-arrived:
		case <-ctx.Done():
			return Block{}, fmt.Errorf("shardnode: awaiting round %d: %w", round, ctx.Err())
		}
	}
}

func (d *NetDisseminator) Close() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return
	}
	d.closed = true
	d.kept = nil
	close(d.arrived)
}

var _ Disseminator = (*NetDisseminator)(nil)
