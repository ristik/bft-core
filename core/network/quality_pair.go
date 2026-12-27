package network

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"slices"
	"sync"
	"time"

	libnetwork "github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/peerstore"
	"github.com/unicitynetwork/bft-core/core/continuity/quality"
	"github.com/unicitynetwork/bft-go-base/types"
)

const (
	ProtocolQualityPair    = "/ab/quality-pair/0.0.1"
	MaxQualityPairRequest  = 128
	MaxQualityPairReply    = 1024
	qualityPairDeadline    = 2 * time.Second
	qualityPairConcurrency = 16
	qualityPairPerPeer     = 4
)

// QualityPairKey is scoped to the node's pinned genesis and the exact TR
// hash. The encoded shard identifier includes the native bit-length marker.
type QualityPairKey struct {
	_         struct{} `cbor:",toarray"`
	Network   types.NetworkID
	Partition types.PartitionID
	Shard     types.ShardID
	TRHash    [32]byte
}

func (k QualityPairKey) Equal(other QualityPairKey) bool {
	return k.Network == other.Network && k.Partition == other.Partition && k.Shard.Equal(other.Shard) && k.TRHash == other.TRHash
}

func (k QualityPairKey) valid() bool {
	return k.Network != 0 && k.Partition != 0 && k.TRHash != [32]byte{}
}

type qualityPairRequest struct {
	_       struct{} `cbor:",toarray"`
	Version uint8
	Key     QualityPairKey
}

type qualityPairReply struct {
	_       struct{} `cbor:",toarray"`
	Version uint8
	Key     QualityPairKey
	Status  uint8
	Pair    []byte
}

// readQualityFrame reads exactly one canonical native frame, including EOF.
// A peer cannot announce a length past the protocol bound or send a second
// request/reply on the same stream.
func readQualityFrame(r io.Reader, dst any, limit uint64) error {
	src := bufio.NewReader(r)
	n, err := readFrameLength(src, limit)
	if err != nil {
		return err
	}
	data := make([]byte, int(n))
	if _, err = io.ReadFull(src, data); err != nil {
		return err
	}
	if err = types.Cbor.Unmarshal(data, dst); err != nil {
		return err
	}
	canonical, err := types.Cbor.Marshal(dst)
	if err != nil || !bytes.Equal(data, canonical) {
		return quality.ErrCanonical
	}
	if _, err = src.ReadByte(); err != io.EOF {
		return quality.ErrLength
	}
	return nil
}

// QualityPairServer serves committed immutable preimages for a pinned scope.
// Unknown keys return missing, and malformed or foreign requests reset.
// Only a bounded number of streams may be served at any instant.
type QualityPairServer struct {
	allowed func(QualityPairKey) bool
	lookup  func(QualityPairKey) ([]byte, error)
	slots   chan struct{}
	mu      sync.Mutex
	perPeer map[peer.ID]int
}

// reservePeer takes one of the host's qualityPairPerPeer places, so that one host cannot hold them all.
func (s *QualityPairServer) reservePeer(id peer.ID) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.perPeer[id] >= qualityPairPerPeer {
		return false
	}
	s.perPeer[id]++
	return true
}

func (s *QualityPairServer) releasePeer(id peer.ID) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.perPeer[id]--; s.perPeer[id] <= 0 {
		delete(s.perPeer, id)
	}
}

func NewQualityPairServer(allowed func(QualityPairKey) bool, lookup func(QualityPairKey) ([]byte, error)) *QualityPairServer {
	return &QualityPairServer{allowed: allowed, lookup: lookup, slots: make(chan struct{}, qualityPairConcurrency), perPeer: make(map[peer.ID]int)}
}

func (s *QualityPairServer) Handler(stream libnetwork.Stream) {
	defer stream.Close()
	id := stream.Conn().RemotePeer()
	if !s.reservePeer(id) {
		_ = stream.Reset()
		return
	}
	defer s.releasePeer(id)
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	default:
		_ = stream.Reset()
		return
	}
	_ = stream.SetDeadline(time.Now().Add(qualityPairDeadline))
	var req qualityPairRequest
	if err := readQualityFrame(stream, &req, MaxQualityPairRequest); err != nil || req.Version != 1 || !req.Key.valid() || s.allowed == nil || !s.allowed(req.Key) || s.lookup == nil {
		_ = stream.Reset()
		return
	}
	reply := qualityPairReply{Version: 1, Key: req.Key}
	raw, err := s.lookup(req.Key)
	switch {
	case errors.Is(err, quality.ErrMissing):
		reply.Status = 1
	case err != nil:
		_ = stream.Reset()
		return
	default:
		if _, err = quality.DecodePair(raw); err != nil {
			_ = stream.Reset()
			return
		}
		reply.Pair = raw
	}
	data, err := types.Cbor.Marshal(reply)
	if err != nil || len(data) > MaxQualityPairReply {
		_ = stream.Reset()
		return
	}
	if _, err = stream.Write(frameMsg(data)); err != nil {
		_ = stream.Reset()
	}
}

// QualityPairPeers includes disconnected configured sources. Creating a
// stream to one of these sources dials it within the fetcher's per-peer
// deadline. Refresh configured addresses before every attempt, including
// startup before the ordinary bootstrap connection pass.
func (p *Peer) QualityPairPeers(members []peer.ID) []peer.ID {
	ids := append(slices.Clone(p.Network().Peers()), members...)
	for _, bp := range bootstrapPeers(p.conf.BootstrapPeers, p.ID()) {
		p.host.Peerstore().AddAddrs(bp.ID, bp.Addrs, peerstore.PermanentAddrTTL)
		ids = append(ids, bp.ID)
	}
	slices.Sort(ids)
	return slices.Compact(slices.DeleteFunc(ids, func(id peer.ID) bool { return id == p.ID() }))
}

type qualityStreamOpener interface {
	CreateStream(context.Context, peer.ID, string) (libnetwork.Stream, error)
}

// QualityPairFetcher allows one outstanding request for a key, with a single
// overall deadline shared across candidate peers. A reply is usable only if
// the caller checks it against its already authenticated authorization.
type QualityPairFetcher struct {
	host   qualityStreamOpener
	mu     sync.Mutex
	active map[string]bool
	next   uint64
}

func NewQualityPairFetcher(host qualityStreamOpener) *QualityPairFetcher {
	return &QualityPairFetcher{host: host, active: make(map[string]bool)}
}

func (f *QualityPairFetcher) Fetch(ctx context.Context, key QualityPairKey, peers []peer.ID, verify func([]byte) error) ([]byte, error) {
	if !key.valid() || f.host == nil || verify == nil {
		return nil, quality.ErrBounds
	}
	data, err := types.Cbor.Marshal(qualityPairRequest{Version: 1, Key: key})
	if err != nil || len(data) > MaxQualityPairRequest {
		return nil, quality.ErrLength
	}
	id := string(data)
	f.mu.Lock()
	if f.active[id] || len(f.active) >= qualityPairConcurrency {
		f.mu.Unlock()
		return nil, quality.ErrMissing
	}
	f.active[id] = true
	start := f.next
	f.next++
	f.mu.Unlock()
	defer func() { f.mu.Lock(); delete(f.active, id); f.mu.Unlock() }()
	ctx, cancel := context.WithTimeout(ctx, qualityPairDeadline)
	defer cancel()
	for i := range peers {
		if ctx.Err() != nil {
			break
		}
		candidate := peers[(start+uint64(i))%uint64(len(peers))]
		attempt, endAttempt := context.WithTimeout(ctx, qualityPairDeadline/4)
		raw, err := f.fetchOne(attempt, candidate, key, data)
		endAttempt()
		if err == nil && verify(raw) == nil {
			return raw, nil
		}
	}
	return nil, quality.ErrMissing
}

func (f *QualityPairFetcher) fetchOne(ctx context.Context, id peer.ID, key QualityPairKey, request []byte) ([]byte, error) {
	stream, err := f.host.CreateStream(ctx, id, ProtocolQualityPair)
	if err != nil {
		return nil, err
	}
	defer stream.Close()
	cancel := context.AfterFunc(ctx, func() { _ = stream.Reset() })
	defer cancel()
	deadline, _ := ctx.Deadline()
	_ = stream.SetDeadline(deadline)
	if _, err = stream.Write(frameMsg(request)); err != nil {
		return nil, err
	}
	if err = stream.CloseWrite(); err != nil {
		return nil, err
	}
	var reply qualityPairReply
	if err = readQualityFrame(stream, &reply, MaxQualityPairReply); err != nil {
		return nil, err
	}
	if reply.Version != 1 || !key.Equal(reply.Key) {
		return nil, quality.ErrMismatch
	}
	if reply.Status == 1 && reply.Pair == nil {
		return nil, quality.ErrMissing
	}
	if reply.Status != 0 {
		return nil, quality.ErrBounds
	}
	if _, err = quality.DecodePair(reply.Pair); err != nil {
		return nil, err
	}
	return reply.Pair, nil
}
