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

	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/mobile/vpntun"

	"github.com/metacubex/gvisor/pkg/tcpip/checksum"
)

func TestMihomoTunHandlerForwardsPacketsThenReleasesDevice(t *testing.T) {
	packets := &packetDevice{input: make(chan []byte, 1), output: make(chan []byte, 1)}
	tunnel := &routeFixture{received: make(chan string, 1)}
	transport, err := vpntun.Open(context.Background(), packets, vpntun.Options{
		MTU: 1500, Addresses: []string{"198.18.0.1/24"},
	}, tunnel)
	if err != nil {
		t.Fatal(err)
	}
	defer transport.Close()
	packets.input <- udpFixture("real payload")
	select {
	case input := <-tunnel.received:
		if input != "198.18.0.3:43201 real payload" {
			t.Fatalf("received at rule tunnel: %q", input)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("TUN packet never reached the Mihomo handler")
	}
	select {
	case packet := <-packets.output:
		if len(packet) < 28 || string(packet[28:]) != "route reply" {
			t.Fatalf("unexpected raw IP response: %x", packet)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Mihomo response never reached the device")
	}
	if err = transport.Close(); err != nil {
		t.Fatal(err)
	}
	if err = transport.Close(); err != nil {
		t.Fatal(err)
	}
	if packets.closed.Load() != 1 || packets.accessing.Load() != 0 || packets.closedDuringIO.Load() {
		t.Fatalf("device close count %d, access after close %d, closed during I/O %v", packets.closed.Load(),
			packets.accessing.Load(), packets.closedDuringIO.Load())
	}
}

func TestVPNAddressFamiliesRemainIndependentOfDNSHijack(t *testing.T) {
	t.Run("IPv4-only with DNS hijack", func(t *testing.T) {
		packets := &packetDevice{input: make(chan []byte, 2), output: make(chan []byte, 2)}
		router := &routeFixture{received: make(chan string, 2)}
		transport, err := vpntun.Open(context.Background(), packets,
			vpntun.Options{MTU: 1500, Addresses: []string{"198.18.0.1/24"}, DNSHijack: true}, router)
		if err != nil {
			t.Fatal(err)
		}
		defer transport.Close()
		packets.input <- udpIPv6Fixture("must not route")
		packets.input <- udpFixture("IPv4 accepted")
		expectPacketRoute(t, router, "198.18.0.3:43201 IPv4 accepted")
		select {
		case extra := <-router.received:
			t.Fatalf("IPv4-only TUN also routed %q", extra)
		case <-time.After(120 * time.Millisecond):
		}
	})
	t.Run("dual-stack without DNS hijack", func(t *testing.T) {
		packets := &packetDevice{input: make(chan []byte, 1), output: make(chan []byte, 1)}
		router := &routeFixture{received: make(chan string, 1)}
		transport, err := vpntun.Open(context.Background(), packets,
			vpntun.Options{MTU: 1500, Addresses: []string{"198.18.0.1/24", "fd00:111::1/126"}}, router)
		if err != nil {
			t.Fatal(err)
		}
		defer transport.Close()
		packets.input <- udpIPv6Fixture("IPv6 accepted")
		expectPacketRoute(t, router, "[fd00:111::3]:43201 IPv6 accepted")
	})
}

func expectPacketRoute(t *testing.T, router *routeFixture, expected string) {
	t.Helper()
	select {
	case received := <-router.received:
		if received != expected {
			t.Fatalf("received at rule tunnel %q, expected %q", received, expected)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("packet never reached the rule tunnel, expected %q", expected)
	}
}

type routeFixture struct{ received chan string }

func (*routeFixture) HandleTCPConn(conn net.Conn, _ *C.Metadata) { _ = conn.Close() }
func (*routeFixture) NatTable() C.NatTable                       { return nil }
func (r *routeFixture) HandleUDPPacket(packet C.UDPPacket, metadata *C.Metadata) {
	defer packet.Drop()
	target := netip.AddrPortFrom(metadata.DstIP, metadata.DstPort)
	r.received <- target.String() + " " + string(packet.Data())
	_, _ = packet.WriteBack([]byte("route reply"), net.UDPAddrFromAddrPort(target))
}

type packetDevice struct {
	input, output  chan []byte
	accessing      atomic.Int32
	closed         atomic.Int32
	closedDuringIO atomic.Bool
}

func (d *packetDevice) ReadPacket(ctx context.Context, buffer []byte) (int, error) {
	d.accessing.Add(1)
	defer d.accessing.Add(-1)
	select {
	case packet := <-d.input:
		return copy(buffer, packet), nil
	case <-ctx.Done():
		return 0, ctx.Err()
	}
}

func (d *packetDevice) WritePacket(ctx context.Context, packet []byte) (int, error) {
	d.accessing.Add(1)
	defer d.accessing.Add(-1)
	select {
	case d.output <- append([]byte(nil), packet...):
		return len(packet), nil
	case <-ctx.Done():
		return 0, ctx.Err()
	}
}

func (*packetDevice) Wake() error { return nil }
func (d *packetDevice) Close() error {
	d.closedDuringIO.Store(d.accessing.Load() != 0)
	d.closed.Add(1)
	return nil
}

func udpFixture(payload string) []byte {
	packet := make([]byte, 28+len(payload))
	packet[0], packet[8], packet[9] = 0x45, 64, 17
	binary.BigEndian.PutUint16(packet[2:], uint16(len(packet)))
	copy(packet[12:], []byte{198, 18, 0, 2})
	copy(packet[16:], []byte{198, 18, 0, 3})
	binary.BigEndian.PutUint16(packet[10:], ^checksum.Checksum(packet[:20], 0))
	binary.BigEndian.PutUint16(packet[20:], 43200)
	binary.BigEndian.PutUint16(packet[22:], 43201)
	binary.BigEndian.PutUint16(packet[24:], uint16(8+len(payload)))
	copy(packet[28:], payload)
	return packet
}

func udpIPv6Fixture(payload string) []byte {
	packet := make([]byte, 48+len(payload))
	packet[0], packet[6], packet[7] = 0x60, 17, 64
	size := uint16(8 + len(payload))
	binary.BigEndian.PutUint16(packet[4:], size)
	copy(packet[8:24], netip.MustParseAddr("fd00:111::2").AsSlice())
	copy(packet[24:40], netip.MustParseAddr("fd00:111::3").AsSlice())
	binary.BigEndian.PutUint16(packet[40:], 43200)
	binary.BigEndian.PutUint16(packet[42:], 43201)
	binary.BigEndian.PutUint16(packet[44:], size)
	copy(packet[48:], payload)
	var pseudo [40]byte
	copy(pseudo[:32], packet[8:40])
	binary.BigEndian.PutUint32(pseudo[32:], uint32(size))
	pseudo[39] = 17
	binary.BigEndian.PutUint16(packet[46:], ^checksum.Checksum(packet[40:], checksum.Checksum(pseudo[:], 0)))
	return packet
}
