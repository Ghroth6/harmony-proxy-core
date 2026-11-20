package resource_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/resource"
)

func TestManagedCancellationPausesEvenBeforeFirstCacheAndResumesAfterManualSuccess(t *testing.T) {
	var requests atomic.Int32
	entered := make(chan struct{})
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if requests.Add(1) == 1 {
			close(entered)
			<-r.Context().Done()
			return
		}
		_, _ = w.Write([]byte("safe managed content"))
	}))
	defer peer.Close()
	path := filepath.Join(t.TempDir(), "resource")
	create := func() *resource.Fetcher[string] {
		vehicle := resource.NewHTTPVehicle(peer.URL, path, "", nil, 3*time.Second, 2048)
		fetcher := resource.NewFetcher("shared-policy", time.Hour, vehicle, nil, func(content []byte) (string, error) {
			return string(content), nil
		}, nil)
		fetcher.EnableManaged(context.Background(), path, "")
		return fetcher
	}
	first := create()
	finished := make(chan string, 1)
	go func() {
		_, code := first.RefreshManaged("", false)
		finished <- code
	}()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("managed GET did not start")
	}
	if out, code := first.CancelManaged(first.ManagedStatus().Attempt); code != "" || !out.Paused {
		t.Fatalf("cancellation: %+v, %s", out, code)
	}
	if code := <-finished; code != "RESOURCE_CANCELLED" {
		t.Fatalf("actual transfer was not cancelled: %s", code)
	}
	_ = first.Close()

	reopened := create()
	defer reopened.Close()
	_, _ = reopened.Initial()
	if out := reopened.ManagedStatus(); out.State != "paused" || !out.Paused || requests.Load() != 1 {
		t.Fatalf("restart bypassed deliberate pause before any cache existed: %+v, %d requests", out, requests.Load())
	}
	if out, code := reopened.RefreshManaged("", false); code != "" || out.Paused || out.State != "updated" || out.RetryAt <= 0 {
		t.Fatalf("successful explicit update did not restore its schedule: %+v, %s", out, code)
	}
	_ = reopened.Close()
	again := create()
	defer again.Close()
	if _, err := again.Initial(); err != nil {
		t.Fatal(err)
	}
	if out := again.ManagedStatus(); out.Paused || out.State != "cached" || requests.Load() != 2 {
		t.Fatalf("restart did not preserve accepted resume and cache: %+v, %d requests", out, requests.Load())
	}
}
