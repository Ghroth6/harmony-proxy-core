package tunnel

import (
	"context"
	"io"
	"sync"
)

// Run binds ingress and its admitted work to one embedded engine generation.
// Listeners keep this tunnel even if a newer configuration starts later.
type Run struct {
	tunnel
	ctx       context.Context
	cancel    context.CancelFunc
	mu        sync.Mutex
	work      sync.WaitGroup
	socketErr error
}

func NewRun() *Run {
	ctx, cancel := context.WithCancel(context.Background())
	r := &Run{ctx: ctx, cancel: cancel}
	r.tunnel.run = r
	return r
}

func (r *Run) enter() bool {
	if r == nil {
		return true
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.ctx.Err() != nil {
		return false
	}
	r.work.Add(1)
	return true
}

func (r *Run) context() context.Context {
	if r == nil {
		return context.Background()
	}
	return r.ctx
}

func (r *Run) leave() {
	if r != nil {
		r.work.Done()
	}
}

// Seal prevents further admissions before Wait starts.
func (r *Run) Seal() {
	r.mu.Lock()
	r.cancel()
	r.mu.Unlock()
}

func (r *Run) Wait() error {
	r.work.Wait()
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.socketErr
}

// A socket may exist before the statistic tracker does. Join its cancellation
// callback before relinquishing ownership, including when Close itself waits.
func (r *Run) interruptOnStop(conn io.Closer) func() {
	if r == nil {
		return func() {}
	}
	done := make(chan struct{})
	stop := context.AfterFunc(r.ctx, func() {
		defer close(done)
		r.recordSocketError(conn.Close())
	})
	return func() {
		if !stop() {
			<-done
		}
	}
}
