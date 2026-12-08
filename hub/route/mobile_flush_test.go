package route

import (
	"sync"
	"testing"
	"time"

	"github.com/metacubex/http"
	"github.com/metacubex/http/httptest"
	"github.com/metacubex/mihomo/component/resolver"
)

type heldCacheFlush struct {
	resolver.Resolver
	entered, release chan struct{}
}

func (c heldCacheFlush) ClearCache() { close(c.entered); <-c.release }

func TestControllerDNSFlushCompletesInsideGeneration(t *testing.T) {
	oldDefault, oldSystem := resolver.DefaultResolver, resolver.SystemResolver
	defer func() { resolver.DefaultResolver, resolver.SystemResolver = oldDefault, oldSystem }()
	c := heldCacheFlush{entered: make(chan struct{}), release: make(chan struct{})}
	var release sync.Once
	unblock := func() { release.Do(func() { close(c.release) }) }
	defer unblock()
	resolver.DefaultResolver = nil
	resolver.SystemResolver = c
	committed := make(chan struct{})
	handle := mobileMutation(func(action func()) bool { action(); close(committed); return true }, flushDnsCache)
	done := make(chan struct{})
	go func() {
		defer close(done)
		handle.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/cache/dns/flush", nil))
	}()
	select {
	case <-c.entered:
	case <-time.After(time.Second):
		t.Fatal("cache flush did not start")
	}
	select {
	case <-committed:
		t.Fatal("generation released before cache write finished")
	default:
	}
	unblock()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("cache flush did not finish")
	}
}
