// Package sourcebudget bounds sequential requests and orders their sources.
package sourcebudget

import (
	"context"
	"slices"
	"sync"
	"time"
)

// Attempt gives each source a useful interval regardless of the list length.
// When two intervals no longer fit, let the current attempt use the remainder.
// The transport still bounds a request to a sole source.
func Attempt(ctx context.Context, remaining int, limit time.Duration) (context.Context, context.CancelFunc) {
	if deadline, ok := ctx.Deadline(); remaining <= 1 || ok && time.Until(deadline) < 2*limit {
		return context.WithCancel(ctx)
	}
	return context.WithTimeout(ctx, limit)
}

const retryAfter = time.Minute

// History remembers recent failures across calls on one node. Its zero value is ready.
type History[K comparable] struct {
	mu     sync.Mutex
	failed map[K]time.Time
}

// Order keeps the configured order among available sources, then tries recent
// failures oldest first. Only the sources eligible for this call are returned.
func Order[T any, K comparable](h *History[K], sources []T, key func(T) K) []T {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := time.Now()
	for id, at := range h.failed {
		if now.Sub(at) >= retryAfter {
			delete(h.failed, id)
		}
	}
	ordered := slices.Clone(sources)
	slices.SortStableFunc(ordered, func(a, b T) int {
		return h.failed[key(a)].Compare(h.failed[key(b)])
	})
	return ordered
}

// Record clears a failure on success and otherwise starts a new retry interval.
func (h *History[K]) Record(id K, err error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if err == nil {
		delete(h.failed, id)
		return
	}
	if h.failed == nil {
		h.failed = make(map[K]time.Time)
	}
	h.failed[id] = time.Now()
}
