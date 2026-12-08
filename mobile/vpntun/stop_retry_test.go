//go:build with_gvisor

package vpntun

import (
	"context"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/tunnel"
)

type heldHandshakeConn struct {
	C.Conn
	entered, release chan struct{}
}

func (*heldHandshakeConn) NeedHandshake() bool { return true }
func (c *heldHandshakeConn) Write([]byte) (int, error) {
	close(c.entered)
	<-c.release
	return 0, resolver.ErrIPNotFound
}

type heldHandshakeProxy struct {
	C.Proxy
	conn    *heldHandshakeConn
	started chan context.Context
}

func (p heldHandshakeProxy) DialContext(ctx context.Context, _ *C.Metadata) (C.Conn, error) {
	p.started <- ctx
	return p.conn, nil
}

func TestStopCanRetryAfterHeldHandshake(t *testing.T) {
	if FixtureHome(t) == "" {
		return
	}
	for _, vpn := range []bool{false, true} {
		t.Run(fmt.Sprintf("vpn_%t", vpn), func(t *testing.T) {
			ln, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			port := ln.Addr().(*net.TCPAddr).Port
			address := ln.Addr().String()
			_ = ln.Close()
			var device PacketDevice
			if vpn {
				device = &stopDevice{make(chan struct{})}
			}
			cfg := fmt.Sprintf("mode: rule\nport: %d\nrules: ['MATCH,DIRECT']\n", port)
			engine := startStopFixture(t, device, cfg)
			engine.stopTimeout = 80 * time.Millisecond
			local, peer := net.Pipe()
			defer peer.Close()
			base := outbound.NewDirect()
			early := &heldHandshakeConn{outbound.NewConn(local, base), make(chan struct{}), make(chan struct{})}
			proxy := heldHandshakeProxy{adapter.NewProxy(base), early, make(chan context.Context, 1)}
			tunnel.UpdateProxies(map[string]C.Proxy{"DIRECT": proxy}, nil)
			client, err := net.DialTimeout("tcp4", address, time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			_, err = fmt.Fprint(client, "CONNECT probe.invalid:443 HTTP/1.1\r\nHost: probe.invalid:443\r\n\r\nx")
			if err != nil {
				t.Fatal(err)
			}
			receiveStopEvent(t, early.entered)
			result := make(chan Snapshot, 1)
			go func() { result <- engine.Stop(1) }()
			select {
			case s := <-result:
				if s.State != "cleanup-failed" || s.Code != "VPN_CALLBACKS_PENDING" {
					t.Errorf("premature or ambiguous receipt: %+v", s)
				}
			case <-time.After(time.Second):
				close(early.release)
				<-result
				t.Fatal("Stop still holds caller after callback deadline")
			}
			if s := engine.Query(1); s.State != "cleanup-failed" {
				t.Errorf("query: %+v", s)
			}
			if s := engine.StartProxy(2, []byte(cfg), ProxyOptions{}); s.Code != "VPN_RUN_BUSY" {
				t.Errorf("new run admitted: %+v", s)
			}
			rebound, err := net.Listen("tcp4", address)
			if err != nil {
				t.Errorf("HTTP listener still owned: %v", err)
			} else {
				_ = rebound.Close()
			}
			close(early.release)
			// Use the production budget for confirming the rest of teardown under host load.
			engine.stopTimeout = 3 * time.Second
			if s := engine.Stop(1); s.State != "stopped" || s.Code != "" {
				t.Fatal(s)
			}
		})
	}
}

func TestStopDuringLockedOperation(t *testing.T) {
	if FixtureHome(t) == "" {
		return
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	address := ln.Addr().String()
	_ = ln.Close()
	engine := startStopFixture(t, nil, fmt.Sprintf("port: %d\nrules: ['MATCH,DIRECT']\n", port))
	engine.stopTimeout = 100 * time.Millisecond
	engine.mu.Lock() // A revision operation is still inside an external callback.
	done := make(chan Snapshot, 1)
	go func() { done <- engine.Stop(1) }()
	select {
	case s := <-done:
		if s.State != "cleanup-failed" || s.Code != "VPN_CALLBACKS_PENDING" {
			t.Error(s)
		}
	case <-time.After(time.Second):
		engine.mu.Unlock()
		<-done
		t.Fatal("the Stop deadline did not include engine lock acquisition")
	}
	rebound, err := net.Listen("tcp4", address)
	if err == nil {
		_ = rebound.Close()
	} else {
		t.Errorf("listener before lock release: %v", err)
	}
	if s := engine.Query(1); s.State != "cleanup-failed" {
		t.Error(s)
	}
	if s := engine.StartProxy(2, nil, ProxyOptions{}); s.Code != "VPN_RUN_BUSY" {
		t.Error(s)
	}
	engine.mu.Unlock()
	engine.stopTimeout = 3 * time.Second
	if s := engine.Stop(1); s.State != "stopped" {
		t.Fatal(s)
	}
}
