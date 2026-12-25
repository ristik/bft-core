package rootchain

import (
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
)

// A node's handshake is answered with the last certificate and everything it may have missed. A node sends a few when it starts, spaced by
// seconds, and later one when it has heard nothing for a while, so it never comes near these limits.
const (
	handshakeBurst = 10
	handshakeEvery = time.Second
)

// answerLimit bounds the handshakes answered per node: handshakeBurst at once, then one every handshakeEvery. The partition loop owns it.
type answerLimit struct {
	now  func() time.Time
	free map[peer.ID]time.Time // when all of the node's answers are available again
}

func newAnswerLimit() *answerLimit {
	return &answerLimit{now: time.Now, free: make(map[peer.ID]time.Time)}
}

// allow takes one of the node's answers. It is called for shard validators only, and nodes that have been quiet are forgotten, so the map
// stays as small as their number.
func (l *answerLimit) allow(id peer.ID) bool {
	now := l.now()
	for other, t := range l.free {
		if !t.After(now) {
			delete(l.free, other)
		}
	}
	free := l.free[id]
	if free.Before(now) {
		free = now
	}
	if free = free.Add(handshakeEvery); free.Sub(now) > handshakeBurst*handshakeEvery {
		return false
	}
	l.free[id] = free
	return true
}
