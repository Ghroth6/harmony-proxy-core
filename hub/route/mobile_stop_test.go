package route

import (
	"context"
	"io"
	stdhttp "net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/http"
	"github.com/metacubex/http/httptest"
	"github.com/metacubex/mihomo/common/utils"
	"github.com/metacubex/mihomo/config"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/tunnel"
)

type pausedStorageInput struct {
	io.Reader
	entered, release chan struct{}
}

type retiringDelay struct {
	C.Proxy
	entered, cancelled, release chan struct{}
}

func (p retiringDelay) URLTest(ctx context.Context, _ string, _ utils.IntRanges[uint16]) (uint16, error) {
	close(p.entered)
	<-ctx.Done()
	close(p.cancelled)
	<-p.release
	return 0, ctx.Err()
}

func TestMobileControllerJoinsCancelledDelay(t *testing.T) {
	probe := retiringDelay{entered: make(chan struct{}), cancelled: make(chan struct{}), release: make(chan struct{})}
	old, providers := tunnel.SwapProxies(map[string]C.Proxy{"probe": probe}, nil)
	defer tunnel.UpdateProxies(old, providers)
	var release sync.Once
	unblock := func() { release.Do(func() { close(probe.release) }) }
	cfg := config.Config{Controller: &config.Controller{ExternalController: "127.0.0.1:0"}}
	c, err := BindMobileController(&cfg, t.TempDir(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	defer unblock()
	c.Activate()
	client := &stdhttp.Client{Timeout: 5 * time.Second, Transport: &stdhttp.Transport{DisableKeepAlives: true}}
	address := "http://" + c.listeners[0].Addr().String() + "/proxies/probe/delay?timeout=15000"
	go func() {
		if resp, err := client.Get(address); err == nil {
			resp.Body.Close()
		}
	}()
	select {
	case <-probe.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("delay did not start")
	}
	done := make(chan error, 1)
	go func() { done <- c.Close() }()
	select {
	case <-probe.cancelled:
	case <-time.After(time.Second):
		t.Fatal("controller did not cancel delay")
	}
	select {
	case <-done:
		t.Fatal("controller returned before delay worker released")
	default:
	}
	unblock()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("controller did not finish after delay released")
	}
}

func (p pausedStorageInput) Read(data []byte) (int, error) {
	select {
	case <-p.entered:
	default:
		close(p.entered)
		<-p.release
	}
	return p.Reader.Read(data)
}

func TestMobileStorageChecksRunAfterReadingBody(t *testing.T) {
	var sealed atomic.Bool
	var rejected atomic.Int32
	router := storageRouter(func(commit func()) bool {
		if sealed.Load() {
			rejected.Add(1)
			return false
		}
		t.Error("storage commit admitted before the request body was read")
		return false
	})
	body := pausedStorageInput{strings.NewReader("123"), make(chan struct{}), make(chan struct{})}
	req := httptest.NewRequest(http.MethodPut, "/key", body)
	reply := httptest.NewRecorder()
	done := make(chan struct{})
	go func() { defer close(done); router.ServeHTTP(reply, req) }()
	select {
	case <-body.entered:
	case <-done:
		t.Fatal("storage returned before reading the request body")
	case <-time.After(time.Second):
		close(body.release)
		t.Fatal("storage never read the request body")
	}
	sealed.Store(true)
	close(body.release)
	<-done
	if rejected.Load() != 1 || reply.Code != http.StatusServiceUnavailable {
		t.Fatal(rejected.Load(), reply.Code)
	}
	router.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodDelete, "/key", nil))
	if rejected.Load() != 2 {
		t.Fatal("delete escaped the generation check")
	}
}
