package network

import "context"

// SendWatch is told of each message to a peer that a Send leaves being sent in the background: SendStarted is called when the
// send starts and the function it returns when it ends, with whether it failed because the context of the Send was cancelled. A send starts
// before Send returns, except a repeat that waits for the copy before it (SendProtocolDescription.OnlyLatest): that starts later or never.
// SendStarted returns nil if the message must not be sent any more. It is asked for each receiver, and for a repeat when its turn comes.
type SendWatch interface {
	SendStarted() (done func(cancelled bool))
}

type sendWatchKey struct{}

// WithSendWatch returns a context whose sends are reported to w.
func WithSendWatch(ctx context.Context, w SendWatch) context.Context {
	return context.WithValue(ctx, sendWatchKey{}, w)
}

// WatchSend reports the start of a send to the watch of ctx. The network calls it, and so does a network that replaces it.
// It returns nil if the message must not be sent.
func WatchSend(ctx context.Context) func(cancelled bool) {
	if w, ok := ctx.Value(sendWatchKey{}).(SendWatch); ok {
		return w.SendStarted()
	}
	return func(bool) {}
}
