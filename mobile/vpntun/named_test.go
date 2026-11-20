//go:build with_gvisor

package vpntun_test

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/metacubex/mihomo/component/ca"
	"github.com/metacubex/mihomo/mobile/protection"
	"github.com/metacubex/mihomo/mobile/vpntun"
)

func TestNamedListenerNeedsAnActualSocketAndReleasesFailedTLSBinding(t *testing.T) {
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
	address, udp := mixedPortFixture(t)
	defer udp.Close()
	for index, fields := range []string{
		"type: tunnel\n    network: []\n    target: 127.0.0.1:9",
		"type: http\n    certificate: ./missing-cert.pem\n    private-key: ./missing-key.pem",
		"type: vless\n    users: [{ username: test, uuid: 064f7d13-9df6-42f8-897a-2e78c1b5c132 }]",
	} {
		input := []byte(fmt.Sprintf("listeners:\n  - name: required\n    %s\n    listen: 127.0.0.1\n    port: %d\n", fields, address.Port))
		result := engine.StartProxy(uint64(index+1), input, options)
		if result.State != "stopped" || result.Code != "VPN_LISTENER_NOT_READY" {
			t.Errorf("named listener %d returned readiness without a bound entry: %+v", index, result)
			engine.Stop(uint64(index + 1))
		}
		assertPortReusable(t, address)
	}
	for index, field := range []string{"redir-port", "tproxy-port"} {
		result := engine.StartProxy(uint64(index+4), []byte(field+": 23458\n"), options)
		if result.State != "stopped" || result.Code != "VPN_TRANSPARENT_LISTENER_UNSUPPORTED" {
			t.Fatalf("top-level %s activation was not explicitly rejected: %+v", field, result)
		}
	}
}

func TestNamedProxyReleasesBothBindingsWhenTheSecondEntryCannotBind(t *testing.T) {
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
	first, firstUDP := mixedPortFixture(t)
	defer firstUDP.Close()
	second, occupied := mixedPortFixture(t)
	defer occupied.Close()
	input := []byte(fmt.Sprintf(`
listeners:
  - { name: http-required, type: http, listen: 127.0.0.1, port: %d }
  - { name: socks-required, type: socks, listen: 127.0.0.1, port: %d }
rules: ['MATCH,DIRECT']
`, first.Port, second.Port))
	result := engine.StartProxy(1, input, options)
	if result.State != "stopped" || result.Code != "VPN_LISTENER_NOT_READY" {
		t.Fatalf("occupied second entry claimed readiness: %+v", result)
	}
	assertPortReusable(t, first)
	assertPortReusable(t, second)
	if err := occupied.Close(); err != nil {
		t.Fatal(err)
	}
	if result = engine.StartProxy(2, input, options); result.State != "running" {
		t.Fatalf("named ports could not be reused by a new run: %+v", result)
	}
	if reload := engine.Reload(2, 1, []byte("tproxy-port: 23458\n")); reload.Applied ||
		reload.State != "running" || reload.Code != "VPN_TRANSPARENT_LISTENER_UNSUPPORTED" {
		t.Fatalf("reload did not retain the named run and report unsupported input: %+v", reload)
	}
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, r.URL.Path)
	}))
	defer origin.Close()
	queryProxy(t, "http", first, origin.URL+"/named-http", "/named-http")
	queryProxy(t, "socks5", second, origin.URL+"/named-socks", "/named-socks")
	if stopped := engine.Stop(2); stopped.State != "stopped" {
		t.Fatalf("stop did not settle named resources: %+v", stopped)
	}
	assertPortReusable(t, first)
	assertPortReusable(t, second)
	rebound, err := net.ListenUDP("udp4", &net.UDPAddr{IP: second.IP, Port: second.Port})
	if err != nil {
		t.Fatalf("named SOCKS UDP socket not reusable after stop: %v", err)
	}
	_ = rebound.Close()
}

func TestFixedNamedListenerBC11(t *testing.T) {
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
	cert, key, _, err := ca.NewRandomTLSKeyPair(ca.KeyPairTypeP256)
	if err != nil {
		t.Fatal(err)
	}
	const password = "loopback-fixture-password"
	const uuid = "064f7d13-9df6-42f8-897a-2e78c1b5c132"
	passwordUsers := []map[string]string{{"username": "test", "password": password}}
	uuidUsers := []map[string]string{{"username": "test", "uuid": uuid}}
	cases := []struct {
		kind string
		tcp  bool
		udp  bool
		tls  bool
		opts map[string]any
	}{
		{kind: "socks", tcp: true, udp: true},
		{kind: "http", tcp: true},
		{kind: "tproxy"},
		{kind: "redir"},
		{kind: "mixed", tcp: true, udp: true},
		{kind: "tunnel", tcp: true, udp: true, opts: map[string]any{"network": []string{"tcp", "udp"}, "target": "127.0.0.1:9"}},
		{kind: "tun"},
		{kind: "shadowsocks", tcp: true, udp: true, opts: map[string]any{"cipher": "aes-128-gcm", "password": password}},
		{kind: "snell", tcp: true, opts: map[string]any{"psk": password, "version": 4}},
		{kind: "vmess", tcp: true, opts: map[string]any{"users": uuidUsers}},
		{kind: "vless", tcp: true, tls: true, opts: map[string]any{"users": uuidUsers}},
		{kind: "trojan", tcp: true, tls: true, opts: map[string]any{"users": passwordUsers}},
		{kind: "hysteria2", udp: true, tls: true, opts: map[string]any{"users": map[string]string{"test": password}}},
		{kind: "hysteria2-realm", tcp: true, tls: true, opts: map[string]any{"token": password}},
		{kind: "tuic", udp: true, tls: true, opts: map[string]any{"users": map[string]string{uuid: password}}},
		{kind: "shadowquic", udp: true, opts: map[string]any{
			"users": passwordUsers, "jls-upstream": map[string]string{"addr": "127.0.0.1:1"},
		}},
		{kind: "anytls", tcp: true, tls: true, opts: map[string]any{"users": map[string]string{"test": password}}},
		{kind: "mieru", tcp: true, opts: map[string]any{"transport": "TCP", "users": map[string]string{"test": password}}},
		{kind: "sudoku", tcp: true, opts: map[string]any{"key": password}},
		{kind: "trusttunnel", tcp: true, tls: true, opts: map[string]any{"users": passwordUsers}},
	}
	for index, fixture := range cases {
		t.Run(fixture.kind, func(t *testing.T) {
			address, reserved := mixedPortFixture(t)
			defer reserved.Close()
			entry := map[string]any{"type": fixture.kind, "name": "required", "listen": "127.0.0.1", "port": address.Port}
			if fixture.tls {
				entry["certificate"], entry["private-key"] = cert, key
			}
			for name, option := range fixture.opts {
				entry[name] = option
			}
			generation := uint64(2*index + 1)
			if fixture.tcp || fixture.udp {
				other, otherUDP := mixedPortFixture(t)
				var occupied io.Closer = otherUDP
				if fixture.tcp {
					if err := otherUDP.Close(); err != nil {
						t.Fatal(err)
					}
					tcp, err := net.ListenTCP("tcp4", other)
					if err != nil {
						t.Fatal(err)
					}
					occupied = tcp
				}
				defer occupied.Close()
				if err := reserved.Close(); err != nil {
					t.Fatal(err)
				}
				entry["port"] = fmt.Sprintf("%d,%d", address.Port, other.Port)
				failed := engine.StartProxy(generation, namedEntryInput(t, entry), options)
				if failed.State != "stopped" || failed.Code != "VPN_LISTENER_NOT_READY" {
					t.Fatalf("required second port was not reported as failed: %+v", failed)
				}
				assertPortReusable(t, address)
				assertNamedUDP(t, address, false)
				if err := occupied.Close(); err != nil {
					t.Fatal(err)
				}
				entry["port"] = address.Port
				generation++
				t.Log("occupied second port rolled back the first TCP/UDP bindings")
			} else if err := reserved.Close(); err != nil {
				t.Fatal(err)
			}
			result := engine.StartProxy(generation, namedEntryInput(t, entry), options)
			if !fixture.tcp && !fixture.udp {
				if result.State != "stopped" || result.Code != "PROXY_NO_USABLE_ENTRY" {
					t.Fatalf("transparent named input was not filtered: %+v", result)
				}
				assertPortReusable(t, address)
				assertNamedUDP(t, address, false)
				t.Log("filtered by mobile normalization, TCP and UDP remain available")
				return
			}
			if result.State != "running" || result.Code != "" {
				t.Fatalf("required named entry did not bind: %+v", result)
			}
			t.Cleanup(func() {
				if stopped := engine.Stop(generation); stopped.State != "stopped" {
					t.Errorf("named listener did not stop: %+v", stopped)
				}
				assertPortReusable(t, address)
				assertNamedUDP(t, address, false)
			})
			if fixture.tcp {
				unexpected, err := net.ListenTCP("tcp4", address)
				if err == nil {
					_ = unexpected.Close()
					t.Fatalf("declared TCP socket is not bound on %s", address)
				}
			} else {
				assertPortReusable(t, address)
			}
			assertNamedUDP(t, address, fixture.udp)
			t.Logf("socket observed on %s: TCP %t, UDP %t", address, fixture.tcp, fixture.udp)
		})
	}
}

func namedEntryInput(t *testing.T, entry map[string]any) []byte {
	t.Helper()
	input, err := json.Marshal(map[string]any{"listeners": []map[string]any{entry}, "rules": []string{"MATCH,DIRECT"}})
	if err != nil {
		t.Fatal(err)
	}
	return input
}

func assertNamedUDP(t *testing.T, address *net.TCPAddr, owned bool) {
	t.Helper()
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: address.IP, Port: address.Port})
	if udp != nil {
		_ = udp.Close()
	}
	if owned && err == nil || !owned && err != nil {
		t.Fatalf("UDP port %d expected occupied=%t: %v", address.Port, owned, err)
	}
}
