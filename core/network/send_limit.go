package network

import (
	"errors"
	"sync"

	"github.com/libp2p/go-libp2p/core/peer"
)

// ErrSendLimit is a message that is not sent because too many of its kind are being sent.
var ErrSendLimit = errors.New("too many of these messages are being sent")

// SendLimit bounds the messages of a protocol that are being sent, for answers to requests of others: a peer that does not read keeps its
// answer in memory. Each peer gets one at a time. Peers that known does not name have places of their own, so that they do not use up those
// of the others. The bytes of all of them are bounded by a shared budget.
type SendLimit struct {
	mu        sync.Mutex
	known     func(peer.ID) bool
	strangers int // places left for peers that are not known
	busy      map[peer.ID]bool
	bytes     *IngressBudget
}

func NewSendLimit(known func(peer.ID) bool, strangers int, bytes *IngressBudget) *SendLimit {
	return &SendLimit{known: known, strangers: strangers, busy: make(map[peer.ID]bool), bytes: bytes}
}

// limitedSend is one message being sent within a limit; nil for a protocol without one.
type limitedSend struct {
	limit    *SendLimit
	to       peer.ID
	stranger bool
	bytes    ingressCharge
}

func (l *SendLimit) begin(to peer.ID) (*limitedSend, error) {
	stranger := !l.known(to) // outside the lock: it may take its own
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.busy[to] || stranger && l.strangers == 0 {
		return nil, ErrSendLimit
	}
	l.busy[to] = true
	if stranger {
		l.strangers--
	}
	return &limitedSend{limit: l, to: to, stranger: stranger}, nil
}

func (s *limitedSend) charge(n int64) error {
	if s == nil {
		return nil
	}
	var ok bool
	if s.bytes, ok = s.limit.bytes.reserve(s.to, n); !ok {
		return ErrSendLimit
	}
	return nil
}

func (s *limitedSend) end() {
	if s == nil {
		return
	}
	s.limit.bytes.release(s.bytes)
	s.limit.mu.Lock()
	defer s.limit.mu.Unlock()
	delete(s.limit.busy, s.to)
	if s.stranger {
		s.limit.strangers++
	}
}
