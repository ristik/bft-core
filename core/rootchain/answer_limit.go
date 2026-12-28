package rootchain

import (
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus"
)

// A node's handshake is answered with the last certificate and everything it may have missed. A refused one may cost the node its
// subscription, so the limits stay above what a node sends (core/shardnode):
//   - A validator that submits nothing sends one for each new certificate, and a shard gets at most one certificate in a root round.
//   - A start sends one, and five more in its first ten seconds while no certificate arrives. A switch of the roots brings four in that time,
//     and becoming a validator one.
//   - The others follow a silence of seconds.
const (
	shortestRootRound = consensus.MinTargetBlockInterval // the least early end that the timing values allow
	handshakeEvery    = shortestRootRound / 2            // twice what the certificates need
	handshakesOfStart = 1 + 5 + 4 + 1
	handshakeBurst    = 2 * handshakesOfStart // a node may start again at once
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
