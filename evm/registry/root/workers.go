package vrroot

import (
	"context"
	"sync"
)

type coordinatorWorkers struct {
	ctx    context.Context
	cancel context.CancelFunc
	mu     sync.Mutex
	wg     sync.WaitGroup
}

func newCoordinatorWorkers(ctx context.Context) *coordinatorWorkers {
	ctx, cancel := context.WithCancel(ctx)
	return &coordinatorWorkers{ctx: ctx, cancel: cancel}
}

// RunWorker runs a worker owned by the coordinator. Close waits for it.
func (v *Coordinator) RunWorker(run func(context.Context)) {
	v.startWorker(context.Background(), run)
}

func (v *Coordinator) startWorker(ctx context.Context, run func(context.Context)) {
	w := v.workers
	if w == nil {
		// Lightweight coordinator fixtures can run individual callbacks.
		go run(ctx)
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.ctx.Err() != nil {
		return
	}
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(w.ctx, cancel)
	w.wg.Go(func() {
		defer cancel()
		defer stop()
		run(ctx)
	})
}

// Close stops admission, cancels and joins workers before their stores are flushed.
func (v *Coordinator) Close() {
	if v == nil || v.workers == nil {
		return
	}
	w := v.workers
	w.mu.Lock()
	w.cancel()
	w.mu.Unlock()
	w.wg.Wait()
}
