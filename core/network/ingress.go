package network

import (
	"errors"
	"math"
	"reflect"
	"sync"
	"sync/atomic"

	"github.com/libp2p/go-libp2p/core/peer"
)

// IngressBudget reserves the bytes of received frames of a protocol (#1032): a frame's declared length is reserved, globally and for
// its peer, before any of its payload is read or allocated, and the reservation is kept while the decoded message waits in the receive
// queue, until the consumer takes it (LibP2PNetwork.Delivered) or it is dropped. A frame that does not fit is refused and its stream
// reset, so the bytes in flight and queued for the protocol never exceed the budget, whatever lengths senders declare.
//
// A budget with a protected share (NewProtectedIngressBudget, #1113) keeps part of the global budget for the peers its priority function
// names at reservation time: the others together reserve at most global minus protected, so they cannot fill the budget against them.
type IngressBudget struct {
	mu      sync.Mutex
	global  int64
	perPeer int64
	// general is what the peers without priority may hold together: global unless a share is protected
	general     int64
	used        int64
	usedGeneral int64
	// ownShare is what every peer without priority may hold in frames of its own, outside the global budget (SetOwnShare)
	ownShare int64
	ownHeld  map[peer.ID]int64
	// own is what every peer of a shared budget (NewSharedBudget) has for itself; general is what they share
	own    int64
	shared bool
	shares map[peer.ID]share
	// minCharge is the least a message received under a shared budget is charged, so that its bytes also bound how many messages wait
	minCharge int64
	// consumerReleases leaves the receive queue as it is: whoever takes a message from it calls Delivered
	consumerReleases bool
	priority         atomic.Pointer[func(peer.ID) bool]
	peers            map[peer.ID]int64
	queued           map[any]ingressCharge
}

// share is what one peer of a shared budget has for itself, and how many bytes beyond that it holds of the shared ones.
type share struct{ own, over int64 }

// ingressCharge is one reservation: its peer, its bytes and whether it was taken from the general share.
type ingressCharge struct {
	peer    peer.ID
	n       int64
	general bool
	own     bool // from the peer's own share
}

// NewIngressBudget is a budget of global bytes in flight and queued, of which one peer may hold at most perPeer.
func NewIngressBudget(global, perPeer int64) *IngressBudget {
	return &IngressBudget{global: global, perPeer: perPeer, general: global, peers: make(map[peer.ID]int64), ownHeld: make(map[peer.ID]int64), queued: make(map[any]ingressCharge)}
}

// NewProtectedIngressBudget is NewIngressBudget with protected of the global bytes kept for the peers SetPriority names: the other peers
// together hold at most global-protected. Until SetPriority is called no peer has priority.
func NewProtectedIngressBudget(global, protected, perPeer int64) *IngressBudget {
	b := NewIngressBudget(global, perPeer)
	b.general = global - max(0, min(protected, global))
	return b
}

// NewSharedBudget is a budget in which every peer has own bytes for itself, which no other peer can use, and all share the shared ones. A
// peer may hold at most as many of the shared bytes as are still free: one peer gets a half of them, two get a third each, and some are
// always left for the next. Received frames are not charged by their declared length but in steps, as their bytes arrive.
func NewSharedBudget(shared, own int64) *IngressBudget {
	b := NewIngressBudget(math.MaxInt64, own+shared/2)
	b.general, b.own, b.shared, b.shares = shared, own, true, make(map[peer.ID]share)
	return b
}

// newSenderBudget is a shared budget in which only the peers known names have bytes of their own; all others live on the shared ones. A
// message is charged at least minCharge. The consumer sees the receive queue itself, with its backlog, and calls Delivered for every
// message it has taken over.
func newSenderBudget(known func(peer.ID) bool, own, shared, minCharge int64) *IngressBudget {
	b := NewSharedBudget(shared, own)
	b.minCharge, b.consumerReleases = minCharge, true
	b.SetPriority(known)
	return b
}

// chargeStep is how many bytes of a received frame a shared budget reserves at a time, before they are read.
const chargeStep = 1 << 20

// SetPriority sets the peers a protected share is kept for (nil: none), or, for a shared budget, the only ones that have bytes of their own
// (nil: every peer has). It must be cheap and safe for concurrent use: it is asked for
// every frame, before its payload is read.
func (b *IngressBudget) SetPriority(f func(peer.ID) bool) {
	if f == nil {
		b.priority.Store(nil)
		return
	}
	b.priority.Store(&f)
}

// SetOwnShare gives every admitted peer without priority n bytes that no other peer can take: its frames are charged to them while they fit, and
// to what the peers without priority have in common after that. The budget is then at most the global bytes and n for each admitted peer.
func (b *IngressBudget) SetOwnShare(n int64) { b.ownShare = n }

func (b *IngressBudget) prioritized(p peer.ID) bool {
	f := b.priority.Load()
	return f != nil && (*f)(p)
}

// reserve reserves n bytes for a frame of p; ok is false (and nothing is reserved) when they do not fit.
func (b *IngressBudget) reserve(p peer.ID, n int64) (c ingressCharge, ok bool) {
	if b.shared {
		return b.reserveShared(p, n)
	}
	general := b.general < b.global && !b.prioritized(p) // outside the lock: the priority function may take its own
	b.mu.Lock()
	defer b.mu.Unlock()
	if general && n >= 0 && n <= b.ownShare-b.ownHeld[p] {
		b.ownHeld[p] += n
		return ingressCharge{peer: p, n: n, own: true}, true
	}
	if n < 0 || n > b.global-b.used || n > b.perPeer-b.peers[p] || (general && n > b.general-b.usedGeneral) {
		return ingressCharge{}, false
	}
	b.used += n
	b.peers[p] += n
	if general {
		b.usedGeneral += n
	}
	return ingressCharge{peer: p, n: n, general: general}, true
}

func (b *IngressBudget) reserveShared(p peer.ID, n int64) (ingressCharge, bool) {
	own := b.own
	if b.priority.Load() != nil && !b.prioritized(p) { // outside the lock: the priority function may take its own
		own = 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	held, had := b.peers[p], b.shares[p].over
	if n < 0 || n > b.perPeer-held {
		return ingressCharge{}, false
	}
	over := max(0, held+n-own)
	used := b.usedGeneral + over - had
	if over > had && over > b.general-used {
		return ingressCharge{}, false
	}
	b.used, b.usedGeneral, b.peers[p], b.shares[p] = b.used+n, used, held+n, share{own: own, over: over}
	return ingressCharge{peer: p, n: n}, true
}

var errIngressBudget = errors.New("ingress budget exhausted")

// grow adds n bytes to a reservation.
func (b *IngressBudget) grow(c *ingressCharge, n int64) error {
	if c.n == 0 {
		n = max(n, b.minCharge)
	}
	if _, ok := b.reserve(c.peer, n); !ok {
		return errIngressBudget
	}
	c.n += n
	return nil
}

func (b *IngressBudget) release(c ingressCharge) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.releaseLocked(c)
}

func (b *IngressBudget) releaseLocked(c ingressCharge) {
	if c.own {
		if b.ownHeld[c.peer] -= c.n; b.ownHeld[c.peer] <= 0 {
			delete(b.ownHeld, c.peer)
		}
		return
	}
	b.used -= c.n
	if s, ok := b.shares[c.peer]; ok {
		over := min(s.over, max(0, b.peers[c.peer]-c.n-s.own))
		b.usedGeneral -= s.over - over
		b.shares[c.peer] = share{own: s.own, over: over}
	}
	if c.general {
		b.usedGeneral -= c.n
	}
	if b.peers[c.peer] -= c.n; b.peers[c.peer] <= 0 {
		delete(b.peers, c.peer)
		delete(b.shares, c.peer)
	}
}

// queue keeps the reservation with the decoded message until it is delivered.
func (b *IngressBudget) queue(msg any, c ingressCharge) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.queued[msg] = c
}

// fromStream reports whether msg can have come from another host: those are pointers. A message this node sent to itself may be a value,
// which need not be a valid key of a map.
func fromStream(msg any) bool { return reflect.ValueOf(msg).Kind() == reflect.Pointer }

// delivered releases the reservation of a message the consumer took; it reports whether the message was one of the budget's.
func (b *IngressBudget) delivered(msg any) bool {
	if !fromStream(msg) {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	c, ok := b.queued[msg]
	if ok {
		delete(b.queued, msg)
		b.releaseLocked(c)
	}
	return ok
}

// Used is the number of bytes reserved.
func (b *IngressBudget) Used() int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	used := b.used
	for _, n := range b.ownHeld {
		used += n
	}
	return used
}
