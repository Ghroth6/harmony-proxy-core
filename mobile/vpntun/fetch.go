//go:build with_gvisor

package vpntun

import (
	"context"
	"errors"
	"sync"

	"github.com/metacubex/mihomo/mobile/subscription"
)

type subscriptionRequest struct {
	generation uint64
	cancel     context.CancelFunc
}

type subscriptionRequests struct {
	mu     sync.Mutex
	active map[uint64]subscriptionRequest
	work   sync.WaitGroup
}

// Fetch borrows the current run's route for one HTTP transfer. The caller
// handles direct transfers outside the VPN process while the run is stopped.
func (e *Engine) Fetch(ctx context.Context, generation, requestID uint64, url string, maxBytes int64) subscription.Result {
	return e.FetchWithConsent(ctx, generation, requestID, url, maxBytes, nil)
}

// FetchWithConsent adds an exact redirect-hop permission to the same run lease.
func (e *Engine) FetchWithConsent(ctx context.Context, generation, requestID uint64, url string, maxBytes int64,
	consent *subscription.DowngradeConsent) subscription.Result {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if code := e.admitFetch(generation, requestID, cancel); code != "" {
		return subscription.Result{Code: code, Route: "none"}
	}
	defer e.requests.work.Done()
	result := subscription.FetchWithConsent(ctx, url, maxBytes, consent)
	e.requests.mu.Lock()
	delete(e.requests.active, requestID)
	// Cancellation and response publication compete under the same lock.
	if errors.Is(ctx.Err(), context.Canceled) {
		result = subscription.Result{Code: "HTTP_CANCELLED", Route: result.Route}
	}
	e.requests.mu.Unlock()
	return result
}

func (e *Engine) admitFetch(generation, requestID uint64, cancel context.CancelFunc) string {
	e.mu.Lock()
	defer e.mu.Unlock()
	if requestID == 0 || requestID > subscription.MaxRequestID {
		return "HTTP_REQUEST_INVALID"
	}
	if generation == 0 || e.last.Generation != generation || e.last.State != "running" ||
		(e.transport != nil && (e.transport.Err() != nil || !e.protected.Ready(generation))) {
		return "HTTP_RUNTIME_UNAVAILABLE"
	}
	e.requests.mu.Lock()
	defer e.requests.mu.Unlock()
	if _, exists := e.requests.active[requestID]; exists {
		return "HTTP_REQUEST_DUPLICATE"
	}
	if e.requests.active == nil {
		e.requests.active = make(map[uint64]subscriptionRequest)
	}
	e.requests.active[requestID] = subscriptionRequest{generation: generation, cancel: cancel}
	e.requests.work.Add(1)
	return ""
}

func (e *Engine) CancelFetch(generation, requestID uint64) bool {
	e.requests.mu.Lock()
	defer e.requests.mu.Unlock()
	if request, active := e.requests.active[requestID]; active && request.generation == generation {
		request.cancel()
		return true
	}
	return false
}

// The caller holds Engine.mu to prevent new admissions while the stopped
// generation's HTTP operations release the route.
func (requests *subscriptionRequests) cancelAll() {
	requests.mu.Lock()
	for _, request := range requests.active {
		request.cancel()
	}
	requests.mu.Unlock()
}

func (requests *subscriptionRequests) stop() {
	requests.cancelAll()
	requests.work.Wait()
}
