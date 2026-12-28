package network

import (
	"bytes"
	"context"
	"sync"

	"github.com/libp2p/go-libp2p/core/peer"
)

// latestSend keeps at most one message of a protocol under way to each receiver. A repeat of that message is not sent beside it: it would
// only take bandwidth from the first. It waits, and goes out at once if the first fails. A different message replaces both, unless it is older
// (WithSendOrder): that one is not sent. Once the network is closed, none starts.
type latestSend struct {
	mu     sync.Mutex
	closed bool
	now    map[peer.ID]*pendingSend
	newest map[peer.ID]uint64 // the highest order taken for each receiver
}

type sendOrderKey struct{}

// WithSendOrder returns a context whose sends have the given order, from 1. After a message, no other with a lower order is sent to the same
// receiver (SendProtocolDescription.OnlyLatest), however late its Send gets here. Without an order a message counts as new.
func WithSendOrder(ctx context.Context, order uint64) context.Context {
	return context.WithValue(ctx, sendOrderKey{}, order)
}

type pendingSend struct {
	data   []byte
	stop   context.CancelFunc
	repeat context.Context // of the repeat that waits, nil without one
}

// begin takes data to send to the receiver. It returns the context to send it with, or false if the same data is under way, and ctx
// waits as the repeat, if a newer message was taken before, or after close.
func (l *latestSend) begin(ctx context.Context, to peer.ID, data []byte) (*pendingSend, context.Context, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return nil, nil, false
	}
	if order, ok := ctx.Value(sendOrderKey{}).(uint64); ok {
		if order < l.newest[to] {
			return nil, nil, false
		}
		if l.newest == nil {
			l.newest = make(map[peer.ID]uint64)
		}
		l.newest[to] = order
	}
	if old := l.now[to]; old != nil {
		if bytes.Equal(old.data, data) {
			old.repeat = ctx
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
	return p, ctx, true
}

// end is called when a send of p has ended. After a failure it returns the context of the repeat, if one waits: the caller sends the data
// again with it. Otherwise nothing is under way to the receiver any more.
func (l *latestSend) end(to peer.ID, p *pendingSend, failed bool) (context.Context, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	p.stop()
	if l.now[to] != p {
		return nil, false // replaced
	}
	if repeat := p.repeat; failed && !l.closed && repeat != nil && repeat.Err() == nil {
		p.repeat = nil
		repeat, p.stop = context.WithCancel(repeat)
		return repeat, true
	}
	delete(l.now, to)
	return nil, false
}

// close lets nothing start any more, neither a new message nor a repeat that waits. What has started before goes on.
func (l *latestSend) close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.closed = true
}
