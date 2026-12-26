// Package sourcebudget divides a request deadline among sequential attempts.
package sourcebudget

import (
	"context"
	"time"
)

// Attempt reserves time for the remaining sources. The last source can use
// the full remainder, subject to its own transport deadline.
func Attempt(ctx context.Context, remaining int, limit time.Duration) (context.Context, context.CancelFunc) {
	if remaining <= 1 {
		return context.WithCancel(ctx)
	}
	if deadline, ok := ctx.Deadline(); ok {
		limit = min(limit, time.Until(deadline)/time.Duration(remaining))
	}
	return context.WithTimeout(ctx, limit)
}
