//go:build with_gvisor

package vpntun_test

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/metacubex/mihomo/mobile/network"
	"github.com/metacubex/mihomo/mobile/protection"
	"github.com/metacubex/mihomo/mobile/vpntun"
)

func TestReloadAdoptsRealBindingsInTheSameVpnAndStopsOnBindFailure(t *testing.T) {
	home := vpnTestHome(t)
	if home == "" {
		return
	}
	var gate protection.Gate
	if code := gate.InstallDialerHook(); code != protection.Success {
		t.Fatalf("install hook: %d", code)
	}
	if code := gate.Register(1, func(_, _ uint64, _ uintptr) int32 { return protection.Success }); code != protection.Success {
		t.Fatalf("register protection: %d", code)
	}
	engine := vpntun.NewEngine(&gate)
	t.Cleanup(func() { engine.Stop(1) })
	publishTestNetwork(t, 1)
	device := &packetDevice{}
	old, oldUDP := mixedPortFixture(t)
	defer oldUDP.Close()
	next, nextUDP := mixedPortFixture(t)
	defer nextUDP.Close()
	blocked, blockedUDP := mixedPortFixture(t)
	defer blockedUDP.Close()
	occupied, err := net.ListenTCP("tcp4", blocked)
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, "same VPN after reload")
	}))
	defer source.Close()
	configuration := func(port int) []byte {
		return []byte(fmt.Sprintf("mode: rule\nport: %d\nrules: ['MATCH,DIRECT']\n", port))
	}
	options := vpntun.Options{Home: home, NetworkGeneration: 1, MTU: 1500, Addresses: []string{"198.18.0.1/24"}}
	if started := engine.Start(1, device, configuration(old.Port), options); started.State != "running" {
		t.Fatalf("start: %+v", started)
	}
	queryProxy(t, "http", old, source.URL, "same VPN after reload")
	if rejected := engine.Reload(1, 7, configuration(next.Port)); rejected.Applied || rejected.State != "running" ||
		rejected.Code != "RUN_RELOAD_REVISION_MISMATCH" || rejected.ProfileRevision != 1 {
		t.Fatalf("obsolete reload changed the live run: %+v", rejected)
	}
	uncheckable := []byte("proxy-providers:\n  dynamic:\n    type: file\n    path: ../outside.yaml\n")
	if refused := engine.Reload(1, 1, uncheckable); refused.Applied || refused.State != "running" || refused.Code != "PROFILE_RESOURCE_DEFERRED" {
		t.Fatalf("uncheckable input was applied: %+v", refused)
	}
	queryProxy(t, "http", old, source.URL, "same VPN after reload")
	if applied := engine.Reload(1, 1, configuration(next.Port)); !applied.Applied || applied.Generation != 1 ||
		applied.State != "running" || applied.ProfileRevision != 2 || device.closed.Load() != 0 || !gate.Ready(1) {
		t.Fatalf("reload replaced resources or did not prove adoption: %+v", applied)
	}
	if status := network.Submit("still-busy", testNetworkBytes(2)); status.Category != "busy" {
		t.Fatalf("reload lost the accepted platform network: %+v", status)
	}
	queryProxy(t, "http", next, source.URL, "same VPN after reload")
	assertPortReusable(t, old)

	if failed := engine.Reload(1, 2, configuration(blocked.Port)); failed.Applied || failed.State != "stopped" ||
		failed.Code != "RUN_RELOAD_LISTENER_NOT_READY" || device.closed.Load() != 1 {
		t.Fatalf("actual bind failure did not stop the run: %+v", failed)
	}
	assertPortReusable(t, next)
	if late := engine.Reload(1, 2, configuration(old.Port)); late.Applied || engine.Query(1).State != "stopped" {
		t.Fatalf("late reload restarted a stopped generation: %+v", late)
	}
}

func TestStartupAndReloadRejectPlatformListenersBeforeActivation(t *testing.T) {
	home := vpnTestHome(t)
	if home == "" {
		return
	}
	var gate protection.Gate
	if gate.InstallDialerHook() != protection.Success {
		t.Fatal("install socket gate")
	}
	publishTestNetwork(t, 1)
	engine := vpntun.NewEngine(&gate)
	port, udp := mixedPortFixture(t)
	defer udp.Close()
	base := fmt.Sprintf("port: %d\nrules: ['MATCH,DIRECT']\n", port.Port)
	options := vpntun.ProxyOptions{Home: home, NetworkGeneration: 1, ConfigurationID: "profile"}
	for i, setting := range []string{"redir-port: 2345", "tproxy-port: 2345", "iptables: {enable: true}"} {
		candidate := []byte(base + setting + "\n")
		generation := uint64(2*i + 1)
		start := engine.StartProxy(generation, candidate, options)
		if start.State != "stopped" || start.Code != "VPN_TRANSPARENT_LISTENER_UNSUPPORTED" {
			t.Fatalf("unexpected start for %s: %+v", setting, start)
		}
		generation++
		if ready := engine.StartProxy(generation, []byte(base), options); ready.State != "running" {
			t.Fatalf("valid start: %+v", ready)
		}
		reload := engine.Reload(generation, 1, candidate)
		if reload.Applied || reload.State != "running" || reload.Code != start.Code || reload.ProfileRevision != 1 {
			t.Fatalf("inconsistent reload for %s: %+v", setting, reload)
		}
		if stopped := engine.Stop(generation); stopped.State != "stopped" {
			t.Fatalf("stop: %+v", stopped)
		}
	}
}

func TestReloadAcceptsTheSameDialTimeOptionsAsStartup(t *testing.T) {
	home := vpnTestHome(t)
	if home == "" {
		return
	}
	var gate protection.Gate
	if gate.InstallDialerHook() != protection.Success {
		t.Fatal("install socket gate")
	}
	publishTestNetwork(t, 1)
	engine := vpntun.NewEngine(&gate)
	defer engine.Stop(1)
	port, udp := mixedPortFixture(t)
	defer udp.Close()
	input := []byte(fmt.Sprintf("port: %d\nproxies: [{name: remote, type: ss, cipher: aes-128-gcm, password: fixture, server: 127.0.0.1, port: 1, tfo: true, mptcp: true}]\nrules: ['MATCH,DIRECT']\n", port.Port))
	start := engine.StartProxy(1, input, vpntun.ProxyOptions{Home: home, NetworkGeneration: 1})
	if start.State != "running" {
		t.Fatalf("start: %+v", start)
	}
	if reload := engine.Reload(1, 1, input); !reload.Applied || reload.ProfileRevision != 2 {
		t.Fatalf("same options admitted at start were rejected at reload: %+v", reload)
	}
	outside := []byte(fmt.Sprintf("port: %d\nproxies: [{name: remote, type: ssh, server: 127.0.0.1, port: 1, username: fixture, private-key: ../other.key}]\n", port.Port))
	if reload := engine.Reload(1, 2, outside); reload.Applied || reload.State != "running" || reload.ProfileRevision != 2 || reload.Code != "PROFILE_ADAPTER_DEFERRED" {
		t.Fatalf("an unowned credential crossed the live profile boundary: %+v", reload)
	}
}
