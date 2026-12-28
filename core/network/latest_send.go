package network

import (
	"bytes"
	"context"
	"sync"

	"github.com/libp2p/go-libp2p/core/peer"
)

// latestSend keeps at most one message of a protocol under way to each receiver. A repeat of that message is not sent beside it: it would
// only take bandwidth from the first. A different message replaces it.
type latestSend struct {
	mu  sync.Mutex
	now map[peer.ID]*pendingSend
}

type pendingSend struct {
	data []byte
	stop context.CancelFunc
}

// begin returns the context to send data to the receiver with, and the function to call when the send has ended. It returns false if the
// same data is under way.
func (l *latestSend) begin(ctx context.Context, to peer.ID, data []byte) (context.Context, func(), bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if old := l.now[to]; old != nil {
		if bytes.Equal(old.data, data) {
			return nil, nil, false
		}
		old.stop()
	}
	ctx, stop := context.WithCancel(ctx)
	p := &pendingSend{data: data, stop: stop}
	if l.now == nil {
		l.now = make(map[peer.ID]*pendingSend)
	}
	l.now[to] = p
	return ctx, func() {
		stop()
		l.mu.Lock()
		defer l.mu.Unlock()
		if l.now[to] == p {
			delete(l.now, to)
		}
	}, true
}
