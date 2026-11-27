//go:build with_gvisor

package vpntun_test

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/metacubex/mihomo/mobile/network"
	"github.com/metacubex/mihomo/mobile/profile"
	"github.com/metacubex/mihomo/mobile/protection"
	"github.com/metacubex/mihomo/mobile/vpntun"
)

func TestVpnNeedsProtectionAndReleasesItsRealListener(t *testing.T) {
	home := vpnTestHome(t)
	if home == "" {
		return
	}
	var gate protection.Gate
	if status := gate.InstallDialerHook(); status != protection.Success {
		t.Fatalf("install hook: %d", status)
	}
	engine := vpntun.NewEngine(&gate)
	address, blocker := mixedPortFixture(t)
	defer blocker.Close()
	configuration := []byte(fmt.Sprintf("mode: rule\nport: %d\nrules:\n  - MATCH,DIRECT\n", address.Port))
	options := vpntun.Options{MTU: 1500, Addresses: []string{"198.18.0.1/24"}, Home: home, NetworkGeneration: 1}
	noProtection := &packetDevice{}
	if attempt := engine.Start(1, noProtection, configuration, options); attempt.State != "stopped" || attempt.Code != "VPN_PROTECTION_UNAVAILABLE" || noProtection.closed.Load() != 1 {
		t.Fatalf("unprotected start failed open or retained the device: %+v", attempt)
	}
	authorize := func(generation uint64) {
		t.Helper()
		if status := gate.Register(generation, func(_, _ uint64, _ uintptr) int32 { return protection.Success }); status != protection.Success {
			t.Fatalf("register protection: %d", status)
		}
	}
	authorize(2)
	absentNetwork := &packetDevice{}
	if attempt := engine.Start(2, absentNetwork, configuration, options); attempt.State != "stopped" ||
		attempt.Code != "NETWORK_GENERATION_MISMATCH" || absentNetwork.closed.Load() != 1 {
		t.Fatalf("start admitted a missing network generation: %+v", attempt)
	}
	publishTestNetwork(t, 1)
	authorize(3)
	partial := &packetDevice{}
	withMixed := []byte(fmt.Sprintf("mode: rule\nmixed-port: %d\nrules:\n  - MATCH,DIRECT\n", address.Port))
	if attempt := engine.Start(3, partial, withMixed, options); attempt.State != "stopped" || attempt.Code != "VPN_LISTENER_NOT_READY" || partial.closed.Load() != 1 {
		t.Fatalf("partial binding overstated readiness or retained the TUN: %+v", attempt)
	}
	if rebound, err := net.ListenTCP("tcp4", address); err != nil {
		t.Fatalf("partial mixed listener retained the TCP port: %v", err)
	} else {
		_ = rebound.Close()
	}
	if err := blocker.Close(); err != nil {
		t.Fatal(err)
	}
	for _, generation := range []uint64{4, 5} {
		authorize(generation)
		device := &packetDevice{}
		if started := engine.Start(generation, device, configuration, options); started.State != "running" || started.Code != "" {
			t.Fatalf("start: %+v", started)
		}
		if conn, err := net.DialTCP("tcp4", nil, address); err != nil {
			t.Fatalf("running listener refused connection: %v", err)
		} else {
			_ = conn.Close()
		}
		if queried := engine.Query(generation); queried.State != "running" {
			t.Fatalf("query: %+v", queried)
		}
		if receipt := network.Submit("busy", testNetworkBytes(2)); receipt.Category != "busy" || receipt.Code != "NETWORK_RUNTIME_BUSY" {
			t.Fatalf("running VPN released its network lease: %+v", receipt)
		}
		blocked := profile.Prepare("active", configuration, home)
		if blocked.State != "deferred" || blocked.Code != "PROFILE_PROCESS_DEFERRED" {
			t.Fatalf("active generation allowed preparation in its process: %+v", blocked)
		}
		duplicate := &packetDevice{}
		if started := engine.Start(generation, duplicate, configuration, options); started.State != "running" ||
			duplicate.closed.Load() != 1 || device.closed.Load() != 0 {
			t.Fatalf("duplicate start altered the active run: %+v", started)
		}
		if stopped := engine.Stop(generation); stopped.State != "stopped" || stopped.Code != "" || device.closed.Load() != 1 {
			t.Fatalf("stop: %+v, device closures %d", stopped, device.closed.Load())
		}
		if rebound, err := net.ListenTCP("tcp4", address); err != nil {
			t.Fatalf("stopped listener did not release the port: %v", err)
		} else {
			_ = rebound.Close()
		}
	}
	publishTestNetwork(t, 2)
}

func TestRunningSubscriptionFetchStopsWithItsGeneration(t *testing.T) {
	home := vpnTestHome(t)
	if home == "" {
		return
	}
	var gate protection.Gate
	if status := gate.InstallDialerHook(); status != protection.Success {
		t.Fatalf("install hook: %d", status)
	}
	started := make(chan struct{}, 1)
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/available" {
			_, _ = fmt.Fprint(w, "mode: rule\n")
			return
		}
		started <- struct{}{}
		<-r.Context().Done()
	}))
	defer source.Close()
	engine := vpntun.NewEngine(&gate)
	if got := engine.Fetch(context.Background(), 1, 1, source.URL, 64); got.Code != "HTTP_RUNTIME_UNAVAILABLE" {
		t.Fatalf("stopped core accepted a runtime request: %+v", got)
	}
	if status := gate.Register(1, func(_, _ uint64, _ uintptr) int32 { return protection.Success }); status != protection.Success {
		t.Fatalf("register: %d", status)
	}
	publishTestNetwork(t, 1)
	options := vpntun.Options{MTU: 1500, Addresses: []string{"198.18.0.1/24"}, Home: home, NetworkGeneration: 1}
	if run := engine.Start(1, &packetDevice{}, []byte("mode: rule\nrules:\n  - MATCH,DIRECT\n"), options); run.State != "running" {
		t.Fatalf("start: %+v", run)
	}
	reply := engine.Fetch(context.Background(), 1, 1, source.URL+"/available", 64)
	if reply.Code != "" || reply.Route != "inner" || string(reply.Body) != "mode: rule\n" {
		t.Fatalf("running download did not use the current rules: %+v", reply)
	}
	done := make(chan string, 1)
	go func() {
		result := engine.Fetch(context.Background(), 1, 2, source.URL, 64)
		done <- result.Route + ":" + result.Code
	}()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("running request never reached the source")
	}
	if snapshot := engine.Stop(1); snapshot.State != "stopped" {
		t.Fatalf("stop: %+v", snapshot)
	}
	if result := <-done; result != "inner:HTTP_CANCELLED" {
		t.Fatalf("stopped generation published or changed route: %s", result)
	}
	if engine.CancelFetch(1, 2) {
		t.Fatal("stopped generation retained its completed request")
	}
}

func publishTestNetwork(t *testing.T, generation uint64) {
	t.Helper()
	if receipt := network.Submit("network", testNetworkBytes(generation)); receipt.Category != "published" || receipt.Generation != generation {
		t.Fatalf("publish loopback observation: %+v", receipt)
	}
}

func testNetworkBytes(generation uint64) []byte {
	return []byte(fmt.Sprintf(`{"schemaVersion":1,"generation":%d,"networkId":73,"vpn":false,"online":true,"dns":[],"interfaces":[{"name":"fixture","mtu":1500,"up":true,"addresses":["127.0.0.1/8"],"routes":[]}]}`, generation))
}

func vpnTestHome(t *testing.T, deadline ...time.Duration) string {
	t.Helper()
	const fixtureHome = "CLASHOH_VPN_TEST_HOME"
	if home := os.Getenv(fixtureHome); home != "" {
		return home
	}
	timeout := 15 * time.Second
	if len(deadline) != 0 {
		timeout = deadline[0]
	}
	child := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$", "-test.timeout="+timeout.String(), "-test.v")
	child.Env = append(os.Environ(), fixtureHome+"="+t.TempDir())
	output, err := child.CombinedOutput()
	if err != nil {
		t.Fatalf("VPN process test failed: %v\n%s", err, output)
	}
	t.Logf("%s", output)
	return ""
}

func mixedPortFixture(t *testing.T) (*net.TCPAddr, *net.UDPConn) {
	t.Helper()
	host := net.IPv4(127, 0, 0, 1)
	// Windows can assign protocol-specific ephemeral port exclusions. Probe
	// both transports in the test range and retain only a port proven usable.
	for attempt := 0; attempt < 24; attempt++ {
		port := 20000 + (os.Getpid()+attempt)%20000
		address := &net.TCPAddr{IP: host, Port: port}
		tcp, err := net.ListenTCP("tcp4", address)
		if err != nil {
			continue
		}
		udp, udpErr := net.ListenUDP("udp4", &net.UDPAddr{IP: host, Port: port})
		if err = tcp.Close(); err != nil {
			if udp != nil {
				_ = udp.Close()
			}
			t.Fatal(err)
		}
		if udpErr != nil {
			continue
		}
		return address, udp
	}
	t.Fatal("no loopback port could be reserved for both TCP and UDP")
	return nil, nil
}
