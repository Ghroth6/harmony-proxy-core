//go:build with_gvisor

package vpntun_test

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"testing"

	"github.com/metacubex/mihomo/mobile/protection"
	"github.com/metacubex/mihomo/mobile/vpntun"
)

func TestVpnNeedsProtectionAndReleasesItsRealListener(t *testing.T) {
	// Mihomo's persisted cache and dialer are process-owned. Keep the test's
	// home in a parent-owned directory so it can be removed after process exit.
	const fixtureHome = "CLASHOH_VPN_TEST_HOME"
	home := os.Getenv(fixtureHome)
	if home == "" {
		child := exec.Command(os.Args[0], "-test.run=^TestVpnNeedsProtectionAndReleasesItsRealListener$", "-test.v")
		child.Env = append(os.Environ(), fixtureHome+"="+t.TempDir())
		output, err := child.CombinedOutput()
		if err != nil {
			t.Fatalf("VPN process test failed: %v\n%s", err, output)
		}
		t.Logf("%s", output)
		return
	}
	var gate protection.Gate
	if status := gate.InstallDialerHook(); status != protection.Success {
		t.Fatalf("install hook: %d", status)
	}
	engine := vpntun.NewEngine(&gate)
	address := freeLocalAddress(t)
	configuration := []byte(fmt.Sprintf("mode: rule\nport: %d\nrules:\n  - MATCH,DIRECT\n", address.Port))
	options := vpntun.Options{MTU: 1500, Addresses: []string{"198.18.0.1/24"}, Home: home}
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
	blocker, err := net.ListenUDP("udp4", &net.UDPAddr{IP: address.IP, Port: address.Port})
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Close()
	authorize(2)
	partial := &packetDevice{}
	withMixed := []byte(fmt.Sprintf("mode: rule\nmixed-port: %d\nrules:\n  - MATCH,DIRECT\n", address.Port))
	if attempt := engine.Start(2, partial, withMixed, options); attempt.State != "stopped" || attempt.Code != "VPN_LISTENER_NOT_READY" || partial.closed.Load() != 1 {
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
	for _, generation := range []uint64{3, 4} {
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
}

func freeLocalAddress(t *testing.T) *net.TCPAddr {
	t.Helper()
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().(*net.TCPAddr)
	if err = listener.Close(); err != nil {
		t.Fatal(err)
	}
	return address
}
