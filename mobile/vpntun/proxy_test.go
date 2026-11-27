//go:build with_gvisor

package vpntun_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/dialer"
	"github.com/metacubex/mihomo/mobile/protection"
	"github.com/metacubex/mihomo/mobile/vpntun"
)

func TestPureProxyForwardsAndReleasesBothRequiredPorts(t *testing.T) {
	home := vpnTestHome(t)
	if home == "" {
		return
	}
	var gate protection.Gate
	if status := gate.InstallDialerHook(); status != protection.Success {
		t.Fatalf("install hook: %d", status)
	}
	engine := vpntun.NewEngine(&gate)
	publishTestNetwork(t, 1)
	options := vpntun.ProxyOptions{Home: home, NetworkGeneration: 1}
	if result := engine.StartProxy(1, []byte("mode: rule\nrules: ['MATCH,DIRECT']\n"), options); result.State != "stopped" ||
		result.Code != "PROXY_NO_USABLE_ENTRY" {
		t.Fatalf("pure setup with no ingress claimed success: %+v", result)
	}
	first, firstUDP := mixedPortFixture(t)
	defer firstUDP.Close()
	second, secondUDP := mixedPortFixture(t)
	defer secondUDP.Close()
	blocked, err := net.ListenTCP("tcp4", second)
	if err != nil {
		t.Fatal(err)
	}
	defer blocked.Close()
	input := []byte(fmt.Sprintf("mode: rule\nport: %d\nsocks-port: %d\nrules: ['MATCH,DIRECT']\n", first.Port, second.Port))
	if result := engine.StartProxy(2, input, options); result.State != "stopped" || result.Code != "VPN_LISTENER_NOT_READY" {
		t.Fatalf("occupied second listener claimed ready: %+v", result)
	}
	assertPortReusable(t, first)
	if err = blocked.Close(); err != nil {
		t.Fatal(err)
	}
	if result := engine.StartProxy(3, input, options); result.State != "stopped" || result.Code != "VPN_LISTENER_NOT_READY" {
		t.Fatalf("occupied SOCKS UDP listener claimed ready: %+v", result)
	}
	assertPortReusable(t, first)
	assertPortReusable(t, second)
	if err = secondUDP.Close(); err != nil {
		t.Fatal(err)
	}

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, "routed request to "+r.URL.Path)
	}))
	defer target.Close()
	for _, generation := range []uint64{4, 5} {
		if result := engine.StartProxy(generation, input, options); result.State != "running" || result.Code != "" {
			t.Fatalf("pure proxy startup: %+v", result)
		}
		if gate.Ready(generation) {
			t.Fatal("pure proxy registered a VPN protection capability")
		}
		if status := gate.Register(generation+1, func(_, _ uint64, _ uintptr) int32 { return protection.Success }); status != protection.Busy {
			t.Fatalf("active pure socket admission was overwritten by a VPN registration: %d", status)
		}
		queryProxy(t, "http", first, target.URL+"/http", "routed request to /http")
		queryProxy(t, "socks5", second, target.URL+"/socks", "routed request to /socks")
		if stopped := engine.Stop(generation); stopped.State != "stopped" {
			t.Fatalf("stop pure proxy: %+v", stopped)
		}
		assertPortReusable(t, first)
		assertPortReusable(t, second)
		rebound, err := net.ListenUDP("udp4", &net.UDPAddr{IP: second.IP, Port: second.Port})
		if err != nil {
			t.Fatalf("SOCKS UDP port still owned after stop: %v", err)
		}
		if err = rebound.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestPureProxyStopDuringUpstreamApplyReleasesTheListener(t *testing.T) {
	home := vpnTestHome(t)
	if home == "" {
		return
	}
	var gate protection.Gate
	if status := gate.InstallDialerHook(); status != protection.Success {
		t.Fatalf("install hook: %d", status)
	}
	engine := vpntun.NewEngine(&gate)
	publishTestNetwork(t, 1)
	address, udp := mixedPortFixture(t)
	defer udp.Close()
	reached := make(chan struct{}, 1)
	var forwarded atomic.Bool
	resume := make(chan struct{})
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/external" {
			forwarded.Store(true)
			_, _ = fmt.Fprint(w, "external request reached the origin")
			return
		}
		select {
		case reached <- struct{}{}:
		default:
		}
		select {
		case <-resume:
			_, _ = fmt.Fprint(w, "proxies:\n  - name: fixture\n    type: direct\n")
		case <-r.Context().Done():
		}
	}))
	defer provider.Close()
	unblock := func() {
		select {
		case <-resume:
		default:
			close(resume)
		}
	}
	defer unblock()
	input := []byte(fmt.Sprintf("mode: rule\nport: %d\nproxy-providers:\n  pending:\n    type: http\n    url: %s\n    path: ./pending.yaml\nrules: ['MATCH,DIRECT']\n", address.Port, provider.URL))
	options := vpntun.ProxyOptions{Home: home, NetworkGeneration: 1, ConfigurationID: "pending-provider"}
	start := make(chan vpntun.Snapshot, 1)
	go func() { start <- engine.StartProxy(1, input, options) }()
	select {
	case <-reached:
	case <-time.After(3 * time.Second):
		t.Fatal("upstream provider never entered the controlled apply window")
	}
	transport := &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: address.String()}), DisableKeepAlives: true}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: time.Second}
	if response, err := client.Get(provider.URL + "/external"); err == nil {
		_ = response.Body.Close()
		if response.StatusCode == http.StatusOK {
			t.Fatal("bound listener reported success before startup committed")
		}
	}
	if forwarded.Load() {
		t.Fatal("external ingress reached the origin before startup committed")
	}
	stop := make(chan vpntun.Snapshot, 1)
	go func() { stop <- engine.Stop(1) }()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	for {
		conn, err := dialer.DialContext(ctx, "tcp4", provider.Listener.Addr().String())
		if conn != nil {
			_ = conn.Close()
		}
		var denied protection.Error
		if errors.As(err, &denied) && denied.Code == protection.Inactive {
			break
		}
		if ctx.Err() != nil {
			t.Fatal("stop during apply did not close fresh physical socket admission")
		}
		time.Sleep(time.Millisecond)
	}
	unblock()
	select {
	case result := <-start:
		if result.State != "stopped" || result.Code != "VPN_START_CANCELLED" {
			t.Fatalf("late apply was published after stop: %+v", result)
		}
	case <-ctx.Done():
		t.Fatal("cancelled startup did not settle")
	}
	select {
	case result := <-stop:
		if result.State != "stopped" {
			t.Fatalf("cancelled start cleanup: %+v", result)
		}
	case <-ctx.Done():
		t.Fatal("stop did not settle after cancellation")
	}
	assertPortReusable(t, address)
	simple := []byte(fmt.Sprintf("port: %d\nrules: ['MATCH,DIRECT']\n", address.Port))
	if result := engine.StartProxy(2, simple, options); result.State != "running" {
		t.Fatalf("fresh generation could not reuse the port: %+v", result)
	}
	if result := engine.Stop(2); result.State != "stopped" {
		t.Fatalf("explicit proxy stop after restart: %+v", result)
	}
}

func queryProxy(t *testing.T, scheme string, address *net.TCPAddr, target, expected string) {
	t.Helper()
	queryProxyWithTimeout(t, scheme, address, target, expected, 3*time.Second)
}

func queryProxyWithTimeout(t *testing.T, scheme string, address *net.TCPAddr, target, expected string, timeout time.Duration) {
	t.Helper()
	via := &url.URL{Scheme: scheme, Host: address.String()}
	transport := &http.Transport{Proxy: http.ProxyURL(via), DisableKeepAlives: true}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: timeout}
	response, err := client.Get(target)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	payload, err := io.ReadAll(response.Body)
	if err != nil || response.StatusCode != http.StatusOK || string(payload) != expected {
		t.Fatalf("%s proxy response: %d %q %v", scheme, response.StatusCode, payload, err)
	}
}

func assertPortReusable(t *testing.T, address *net.TCPAddr) {
	t.Helper()
	listener, err := net.ListenTCP("tcp4", address)
	if err != nil {
		t.Fatalf("port %s remains owned: %v", address, err)
	}
	if err = listener.Close(); err != nil {
		t.Fatal(err)
	}
}
