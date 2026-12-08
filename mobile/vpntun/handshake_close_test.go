//go:build with_gvisor

package vpntun_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/mobile/protection"
	"github.com/metacubex/mihomo/mobile/vpntun"
	"github.com/metacubex/mihomo/tunnel"
)

type failedEarlyClose struct {
	C.Conn
	entered, closed chan struct{}
	once            sync.Once
}

func (*failedEarlyClose) NeedHandshake() bool { return true }
func (c *failedEarlyClose) Write([]byte) (int, error) {
	close(c.entered)
	<-c.closed
	return 0, resolver.ErrIPNotFound
}
func (c *failedEarlyClose) Close() error {
	c.once.Do(func() { c.Conn.Close(); close(c.closed) })
	return errors.New("handshake socket did not confirm release")
}

type failedEarlyProxy struct {
	C.Proxy
	conn C.Conn
}

func (p failedEarlyProxy) DialContext(context.Context, *C.Metadata) (C.Conn, error) {
	return p.conn, nil
}

func TestStopPreservesPreTrackerHandshakeCloseFailure(t *testing.T) {
	home := vpnTestHome(t)
	if home == "" {
		return
	}
	addr, reservation := mixedPortFixture(t)
	reservation.Close()
	publishTestNetwork(t, 1)
	engine := vpntun.NewEngine(&protection.Gate{})
	cfg := []byte(fmt.Sprintf("port: %d\nrules: ['MATCH,DIRECT']\n", addr.Port))
	s := engine.StartProxy(1, cfg, vpntun.ProxyOptions{Home: home, NetworkGeneration: 1})
	if s.State != "running" {
		t.Fatal(s)
	}
	defer engine.Stop(1)
	local, peer := net.Pipe()
	defer peer.Close()
	base := outbound.NewDirect()
	early := &failedEarlyClose{Conn: outbound.NewConn(local, base), entered: make(chan struct{}), closed: make(chan struct{})}
	defer early.Close()
	tunnel.UpdateProxies(map[string]C.Proxy{"DIRECT": failedEarlyProxy{adapter.NewProxy(base), early}}, nil)
	client, err := net.DialTimeout("tcp4", addr.String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if _, err = fmt.Fprint(client, "CONNECT probe.invalid:443 HTTP/1.1\r\nHost: probe.invalid:443\r\n\r\nx"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-early.entered:
	case <-time.After(time.Second):
		t.Fatal("early handshake never started")
	}
	for i := 0; i < 2; i++ {
		if s := engine.Stop(1); s.State != "cleanup-failed" || s.Code != "VPN_RELEASE_FAILED" {
			t.Fatal(s)
		}
	}
}
