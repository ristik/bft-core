package vrroot

import (
	"context"
	"slices"
	"sync"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus"
)

// liveNet delivers every message to its receivers in order, and drops one to a root that does not run.
type liveNet struct {
	mu      sync.Mutex
	boxes   map[peer.ID]chan any
	filter  func(from, to peer.ID, msg any) bool
	delay   func(from, to peer.ID, msg any) time.Duration
	replace func(from, to peer.ID, msg any) any
	served  map[peer.ID]*consensus.ConsensusManager
}

// serve lets the other roots fetch from a running root; nil ends it.
func (n *liveNet) serve(id peer.ID, cm *consensus.ConsensusManager) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.served == nil {
		n.served = map[peer.ID]*consensus.ConsensusManager{}
	}
	if delete(n.served, id); cm != nil {
		n.served[id] = cm
	}
}

// running returns the serving roots among ids, or all of them, without self.
func (n *liveNet) running(self peer.ID, ids ...peer.ID) (cms []*consensus.ConsensusManager) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for id, cm := range n.served {
		if id != self && (len(ids) == 0 || slices.Contains(ids, id)) {
			cms = append(cms, cm)
		}
	}
	return cms
}

type liveConn struct {
	net *liveNet
	id  peer.ID
	in  chan any
}

func (n *liveNet) connect(id peer.ID) *liveConn {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.boxes == nil {
		n.boxes = map[peer.ID]chan any{}
	}
	n.boxes[id] = make(chan any, 1<<14)
	return &liveConn{net: n, id: id, in: n.boxes[id]}
}

func (c *liveConn) ReceivedChannel() <-chan any { return c.in }

func (c *liveConn) Send(_ context.Context, msg any, to ...peer.ID) error {
	c.net.mu.Lock()
	defer c.net.mu.Unlock()
	for _, id := range to {
		if c.net.filter != nil && c.net.filter(c.id, id, msg) {
			continue
		}
		msg := msg
		if c.net.replace != nil {
			msg = c.net.replace(c.id, id, msg)
		}
		if c.net.delay != nil {
			if d := c.net.delay(c.id, id, msg); d > 0 {
				time.AfterFunc(d, func() {
					c.net.mu.Lock()
					defer c.net.mu.Unlock()
					c.net.deliver(id, msg)
				})
				continue
			}
		}
		c.net.deliver(id, msg)
	}
	return nil
}

func (n *liveNet) deliver(id peer.ID, msg any) {
	select {
	case n.boxes[id] <- msg:
	default:
	}
}
