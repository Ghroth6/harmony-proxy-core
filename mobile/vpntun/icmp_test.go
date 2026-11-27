//go:build with_gvisor

package vpntun_test

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/gvisor/pkg/tcpip/checksum"
	"github.com/metacubex/mihomo/mobile/protection"
	"github.com/metacubex/mihomo/mobile/vpntun"
)

const requestTTL byte = 27
const echoFixturePayload = "clashoh-icmp-fixture"

func TestVPNICMPProtectFailureDoesNotProduceSyntheticEcho(t *testing.T) {
	if vpnTestHome(t) == "" {
		return
	}
	var gate protection.Gate
	if code := gate.InstallDialerHook(); code != protection.Success {
		t.Fatalf("install hook: %d", code)
	}
	var requests atomic.Int32
	if code := gate.Register(1, func(_, _ uint64, _ uintptr) int32 {
		requests.Add(1)
		return protection.PlatformFailure
	}); code != protection.Success {
		t.Fatalf("register protection: %d", code)
	}
	defer gate.Unregister(1)
	device := &packetDevice{input: make(chan []byte, 2), output: make(chan []byte, 2)}
	transport, err := vpntun.Open(context.Background(), device,
		vpntun.Options{MTU: 1500, Addresses: []string{"198.18.0.1/24", "fd00:111::1/126"}},
		&routeFixture{})
	if err != nil {
		t.Fatal(err)
	}
	defer transport.Close()

	source := netip.MustParseAddr("198.18.0.2")
	onLink := netip.MustParseAddr("198.18.0.3")
	// The protection callback denies before any packet can leave the host.
	// A loopback destination would be short-circuited by the link filter.
	ordinary := netip.MustParseAddr("198.19.0.1")
	device.input <- echoRequest(source, onLink, 1)
	if ttl := echoReplyTTL(t, device, onLink, 1); ttl != requestTTL {
		t.Fatalf("on-link echo did not keep the fabricated TTL: %d", ttl)
	}
	if calls := requests.Load(); calls != 0 {
		t.Fatalf("on-link synthetic reply requested protection %d times", calls)
	}
	device.input <- echoRequest(source, ordinary, 2)
	device.input <- echoRequest(source, onLink, 3)
	_ = echoReplyTTL(t, device, onLink, 3)
	select {
	case reply := <-device.output:
		t.Fatalf("protected ordinary target returned an unsolicited reply: %x", reply)
	case <-time.After(120 * time.Millisecond):
	}
	if calls := requests.Load(); calls == 0 {
		t.Log("the host refused the raw ICMP socket before reaching protection")
	} else {
		t.Logf("actual raw ICMP protection callback denied %d socket(s)", calls)
	}
}

func TestVPNICMPOrdinaryTargetUsesTheKernelEcho(t *testing.T) {
	dest := hostPrivateIPv4(t)
	probe, err := net.Dial("ip4:icmp", dest.String())
	if err != nil {
		t.Skipf("host raw ICMP socket unavailable: %v", err)
	}
	_ = probe.Close()
	verifyKernelEcho(t, dest, 1)
}

func verifyKernelEcho(t *testing.T, dest netip.Addr, minimumProtectRequests int32) {
	t.Helper()
	if vpnTestHome(t) == "" {
		return
	}
	var gate protection.Gate
	if code := gate.InstallDialerHook(); code != protection.Success {
		t.Fatalf("install hook: %d", code)
	}
	var requests atomic.Int32
	if code := gate.Register(1, func(_, _ uint64, _ uintptr) int32 {
		requests.Add(1)
		return protection.Success
	}); code != protection.Success {
		t.Fatalf("register protection: %d", code)
	}
	defer gate.Unregister(1)
	device := &packetDevice{input: make(chan []byte, 1), output: make(chan []byte, 1)}
	transport, err := vpntun.Open(context.Background(), device,
		vpntun.Options{MTU: 1500, Addresses: []string{"198.18.0.1/24"}}, &routeFixture{})
	if err != nil {
		t.Fatal(err)
	}
	defer transport.Close()
	source := netip.MustParseAddr("198.18.0.2")
	device.input <- echoRequest(source, dest, 4)
	ttl := echoReplyTTL(t, device, dest, 4)
	if requests.Load() < minimumProtectRequests || ttl == requestTTL {
		t.Fatalf("reply was not confirmed through the protected kernel socket: TTL %d, requests %d", ttl, requests.Load())
	}
	if err = transport.Close(); err != nil {
		t.Fatalf("close VPN transport with a live ICMP route: %v", err)
	}
	t.Logf("kernel echo TTL %d, protected socket requests %d", ttl, requests.Load())
}

func hostPrivateIPv4(t *testing.T) netip.Addr {
	t.Helper()
	addresses, err := net.InterfaceAddrs()
	if err != nil {
		t.Skipf("local interface addresses unavailable: %v", err)
	}
	for _, address := range addresses {
		prefix, err := netip.ParsePrefix(address.String())
		if err == nil && prefix.Addr().Is4() && prefix.Addr().IsPrivate() {
			// The target address is already assigned to this host.
			return prefix.Addr()
		}
	}
	t.Skip("no private IPv4 address assigned to this host")
	return netip.Addr{}
}

func echoRequest(source, destination netip.Addr, sequence uint16) []byte {
	packet := make([]byte, 28+len(echoFixturePayload))
	packet[0], packet[8], packet[9], packet[20] = 0x45, requestTTL, 1, 8
	binary.BigEndian.PutUint16(packet[2:], uint16(len(packet)))
	copy(packet[12:16], source.AsSlice())
	copy(packet[16:20], destination.AsSlice())
	binary.BigEndian.PutUint16(packet[10:], ^checksum.Checksum(packet[:20], 0))
	binary.BigEndian.PutUint16(packet[24:], 0x166a)
	binary.BigEndian.PutUint16(packet[26:], sequence)
	copy(packet[28:], echoFixturePayload)
	binary.BigEndian.PutUint16(packet[22:], ^checksum.Checksum(packet[20:], 0))
	return packet
}

func echoReplyTTL(t *testing.T, device *packetDevice, source netip.Addr, sequence uint16) byte {
	t.Helper()
	select {
	case packet := <-device.output:
		if len(packet) < 28 || packet[20] != 0 || source != netip.AddrFrom4([4]byte(packet[12:16])) ||
			binary.BigEndian.Uint16(packet[24:]) != 0x166a || binary.BigEndian.Uint16(packet[26:]) != sequence ||
			string(packet[28:]) != echoFixturePayload {
			t.Fatalf("unexpected IPv4 echo reply for %s sequence %d: %x", source, sequence, packet)
		}
		return packet[8]
	case <-time.After(3 * time.Second):
		t.Fatalf("IPv4 echo reply for %s sequence %d did not arrive", source, sequence)
		return 0
	}
}
