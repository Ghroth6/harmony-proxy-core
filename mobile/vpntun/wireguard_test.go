//go:build with_gvisor

package vpntun_test

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/mobile/protection"
	"github.com/metacubex/mihomo/mobile/vpntun"
	"github.com/metacubex/mipstack"
	wgconn "github.com/metacubex/wireguard-go/conn"
	"github.com/metacubex/wireguard-go/device"
	"github.com/metacubex/wireguard-go/tun"
)

func TestFixedWireGuardReachesAnIndependentPeerAndReleases(t *testing.T) {
	home := vpnTestHome(t)
	if home == "" {
		return
	}
	var gate protection.Gate
	if code := gate.InstallDialerHook(); code != protection.Success {
		t.Fatalf("install fixed socket hook: %d", code)
	}
	publishTestNetwork(t, 1)
	clientKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serverKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const clientAddress = "198.18.117.10"
	server := netip.MustParsePrefix("198.18.117.2/24")
	serverPort, stack, peer := independentWireGuardPeer(t, server, serverKey, clientKey.PublicKey(), clientAddress+"/32")
	entry, reservation := mixedPortFixture(t)
	if err = reservation.Close(); err != nil {
		t.Fatal(err)
	}
	var requests atomic.Int32
	var datagrams atomic.Int32
	tcp, err := stack.ListenTCP(context.Background(), "tcp4", netip.AddrPortFrom(server.Addr(), 0))
	if err != nil {
		t.Fatal(err)
	}
	origin := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		_, _ = fmt.Fprint(w, "inside WireGuard "+r.URL.Path)
	})}
	go func() { _ = origin.Serve(tcp) }()
	t.Cleanup(func() { _ = origin.Close() })
	udp, err := stack.ListenUDP(context.Background(), "udp4", netip.AddrPortFrom(server.Addr(), 0))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = udp.Close() })
	go func() {
		buffer := make([]byte, 128)
		for {
			count, source, err := udp.ReadFrom(buffer)
			if err != nil {
				return
			}
			datagrams.Add(1)
			_, _ = udp.WriteTo(append([]byte("echo "), buffer[:count]...), source)
		}
	}()
	configure := func(stackMode, privateKey string) []byte {
		return []byte(fmt.Sprintf("mode: rule\nmixed-port: %d\nproxies:\n"+
			"  - name: actual-wg\n    type: wireguard\n    server: 127.0.0.1\n    port: %d\n    ip: %s\n"+
			"    private-key: %q\n    public-key: %q\n    allowed-ips: [%q]\n    ip-stack: {mode: %s}\n    udp: true\n"+
			"rules: ['MATCH,actual-wg']\n",
			entry.Port, serverPort, clientAddress, privateKey, base64.StdEncoding.EncodeToString(serverKey.PublicKey().Bytes()),
			server.Addr().String()+"/32", stackMode))
	}
	engine := vpntun.NewEngine(&gate)
	options := vpntun.ProxyOptions{Home: home, NetworkGeneration: 1}
	for index, mode := range []string{"mips", "gvisor"} {
		t.Run(mode, func(t *testing.T) {
			generation := uint64(index + 1)
			t.Cleanup(func() { engine.Stop(generation) })
			started := engine.StartProxy(generation, configure(mode, base64.StdEncoding.EncodeToString(clientKey.Bytes())), options)
			if started.State != "running" {
				t.Fatalf("start with %s: %+v", mode, started)
			}
			queryProxy(t, "http", entry, "http://"+tcp.Addr().String()+"/"+mode, "inside WireGuard /"+mode)
			queryProtocolUDP(t, entry, udp.LocalAddr().String())
			if requests.Load() != int32(index+1) || datagrams.Load() != int32(index+1) {
				t.Fatalf("independent peer did not see both private endpoints: %d %d", requests.Load(), datagrams.Load())
			}
			receipt, err := peer.IpcGet()
			if err != nil || !strings.Contains(receipt, "public_key="+fmt.Sprintf("%x", clientKey.PublicKey().Bytes())) ||
				strings.Contains(receipt, "last_handshake_time_sec=0\n") {
				t.Fatalf("independent peer did not observe an authenticated handshake: %v", err)
			}
			if mode == "gvisor" {
				failed := engine.Reload(generation, 1, configure(mode, "invalid-base64"))
				if failed.Applied || failed.State != "stopped" || failed.Code != "RUN_RELOAD_PARSE_FAILED" {
					t.Fatalf("invalid replacement did not retire the former peer: %+v", failed)
				}
			}
			if stopped := engine.Stop(generation); stopped.State != "stopped" {
				t.Fatalf("WireGuard did not stop: %+v", stopped)
			}
			assertPortReusable(t, entry)
		})
	}
}

func independentWireGuardPeer(t *testing.T, prefix netip.Prefix, own *ecdh.PrivateKey, client *ecdh.PublicKey,
	allowed string) (uint16, *mipstack.Stack, *device.Device) {
	t.Helper()
	stack, err := mipstack.New(mipstack.Config{LocalAddresses: []netip.Prefix{prefix}, MTU: 1420})
	if err != nil {
		t.Fatal(err)
	}
	if err = stack.Start(); err != nil {
		_ = stack.Close()
		t.Fatal(err)
	}
	netDevice := &loopbackWireGuardDevice{Stack: stack, events: make(chan tun.Event)}
	bind := &wireGuardLoopbackBind{}
	peer := device.NewDevice(netDevice, bind, device.NewLogger(device.LogLevelSilent, ""), 1)
	t.Cleanup(peer.Close)
	keys := fmt.Sprintf("private_key=%x\nlisten_port=0\nreplace_peers=true\npublic_key=%x\nallowed_ip=%s\n",
		own.Bytes(), client.Bytes(), allowed)
	if err = peer.IpcSet(keys); err != nil {
		t.Fatal(err)
	}
	if err = peer.Up(); err != nil {
		t.Fatal(err)
	}
	port := bind.port()
	if port == 0 {
		t.Fatal("independent WireGuard peer has no loopback port")
	}
	return port, stack, peer
}

type loopbackWireGuardDevice struct {
	*mipstack.Stack
	events chan tun.Event
	closed sync.Once
}

func (d *loopbackWireGuardDevice) Events() <-chan tun.Event { return d.events }
func (d *loopbackWireGuardDevice) File() *os.File           { return nil }
func (d *loopbackWireGuardDevice) Close() error {
	d.closed.Do(func() { close(d.events) })
	return d.Stack.Close()
}

type wireGuardLoopbackBind struct {
	mu     sync.Mutex
	socket *net.UDPConn
}

func (b *wireGuardLoopbackBind) port() uint16 {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.socket == nil {
		return 0
	}
	return b.socket.LocalAddr().(*net.UDPAddr).AddrPort().Port()
}
func (b *wireGuardLoopbackBind) BatchSize() int       { return 1 }
func (b *wireGuardLoopbackBind) SetMark(uint32) error { return nil }
func (b *wireGuardLoopbackBind) Open(port uint16) ([]wgconn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.socket != nil {
		return nil, 0, wgconn.ErrBindAlreadyOpen
	}
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)})
	if err != nil {
		return nil, 0, err
	}
	b.socket = socket
	receive := func(packets [][]byte, sizes []int, endpoints []wgconn.Endpoint) (int, error) {
		count, address, err := socket.ReadFromUDPAddrPort(packets[0])
		if err != nil {
			return 0, err
		}
		sizes[0] = count
		endpoints[0] = &wgconn.StdNetEndpoint{AddrPort: address}
		return 1, nil
	}
	return []wgconn.ReceiveFunc{receive}, socket.LocalAddr().(*net.UDPAddr).AddrPort().Port(), nil
}
func (b *wireGuardLoopbackBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.socket == nil {
		return nil
	}
	err := b.socket.Close()
	b.socket = nil
	return err
}
func (b *wireGuardLoopbackBind) ParseEndpoint(raw string) (wgconn.Endpoint, error) {
	addr, err := netip.ParseAddrPort(raw)
	if err != nil || !addr.Addr().IsLoopback() {
		return nil, fmt.Errorf("expected loopback peer")
	}
	return &wgconn.StdNetEndpoint{AddrPort: addr}, nil
}
func (b *wireGuardLoopbackBind) Send(packets [][]byte, endpoint wgconn.Endpoint) error {
	addr, ok := endpoint.(*wgconn.StdNetEndpoint)
	if !ok || !addr.Addr().IsLoopback() {
		return wgconn.ErrWrongEndpointType
	}
	b.mu.Lock()
	socket := b.socket
	b.mu.Unlock()
	if socket == nil {
		return net.ErrClosed
	}
	_ = socket.SetWriteDeadline(time.Now().Add(3 * time.Second))
	for _, packet := range packets {
		if _, err := socket.WriteToUDPAddrPort(packet, addr.AddrPort); err != nil {
			return err
		}
	}
	return nil
}
