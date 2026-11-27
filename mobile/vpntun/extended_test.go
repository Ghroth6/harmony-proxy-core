//go:build with_gvisor

package vpntun_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/http"
	"github.com/metacubex/mihomo/component/nat"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/listener/inbound"
	"github.com/metacubex/mihomo/mobile/protection"
	"github.com/metacubex/mihomo/mobile/vpntun"
	hysteria "github.com/metacubex/mihomo/transport/hysteria/core"
	"github.com/metacubex/mihomo/transport/masque"
	"github.com/metacubex/mihomo/transport/socks5"
	tuicTypes "github.com/metacubex/mihomo/transport/tuic/types"
	"github.com/metacubex/mihomo/tunnel"
	"github.com/metacubex/quic-go"
	"github.com/metacubex/quic-go/http3"
	"github.com/metacubex/tls"
)

const localProtocolPassword = "fixture-transport"
const localProtocolUUID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"

type localProtocolPeer interface {
	Listen(C.Tunnel) error
	Address() string
	Close() error
}

func TestFixedExtendedTransportRoutesAndRetiresPools(t *testing.T) {
	home := vpnTestHome(t)
	if home == "" {
		return
	}
	var gate protection.Gate
	if status := gate.InstallDialerHook(); status != protection.Success {
		t.Fatalf("install fixed socket hook: %d", status)
	}
	publishTestNetwork(t, 1)
	cert, key := protocolTestCertificate(t)
	masqueOptions, masquePeer := protocolMasquePeer(t)
	base := inbound.BaseOption{NameStr: "locked-peer", Listen: "127.0.0.1", Port: "0"}
	users := map[string]string{"fixture": localProtocolPassword}
	cases := []struct {
		name     string
		fields   string
		datagram bool
		peer     func(*testing.T) (localProtocolPeer, error)
	}{
		{"hysteria-udp", "type: hysteria, protocol: udp, up: 10 Mbps, down: 10 Mbps, auth-str: " + localProtocolPassword +
			", skip-cert-verify: true", false, func(*testing.T) (localProtocolPeer, error) {
			pair, err := tls.X509KeyPair([]byte(cert), []byte(key))
			if err != nil {
				return nil, err
			}
			return &hysteriaFixturePeer{certificate: pair}, nil
		}},
		{"hysteria2", "type: hysteria2, password: " + localProtocolPassword + ", skip-cert-verify: true", true,
			func(*testing.T) (localProtocolPeer, error) {
				return inbound.NewHysteria2(&inbound.Hysteria2Option{BaseOption: base, Users: users, Certificate: cert, PrivateKey: key})
			}},
		{"tuic", "type: tuic, uuid: " + localProtocolUUID + ", password: " + localProtocolPassword + ", skip-cert-verify: true", true,
			func(*testing.T) (localProtocolPeer, error) {
				return inbound.NewTuic(&inbound.TuicOption{BaseOption: base, Users: map[string]string{localProtocolUUID: localProtocolPassword},
					Certificate: cert, PrivateKey: key})
			}},
		{"anytls", "type: anytls, password: " + localProtocolPassword + ", skip-cert-verify: true", false,
			func(*testing.T) (localProtocolPeer, error) {
				return inbound.NewAnyTLS(&inbound.AnyTLSOption{BaseOption: base, Users: users, Certificate: cert, PrivateKey: key})
			}},
		{"shadowquic", "type: shadowquic, username: fixture, password: " + localProtocolPassword, true,
			func(*testing.T) (localProtocolPeer, error) {
				return inbound.NewShadowQuic(&inbound.ShadowQuicOption{BaseOption: base,
					Users:       []inbound.ShadowQuicUser{{Username: "fixture", Password: localProtocolPassword}},
					JLSUpstream: inbound.ShadowQuicJLSUpstream{Addr: "127.0.0.1:1"}})
			}},
		{"mieru", "type: mieru, transport: TCP, username: fixture, password: " + localProtocolPassword, false,
			func(t *testing.T) (localProtocolPeer, error) {
				available, udp := mixedPortFixture(t)
				_ = udp.Close()
				base := base
				base.Port = fmt.Sprint(available.Port)
				return inbound.NewMieru(&inbound.MieruOption{BaseOption: base, Users: users, Transport: "TCP"})
			}},
		{"sudoku", "type: sudoku, http-mask: false, key: " + localProtocolPassword, false,
			func(*testing.T) (localProtocolPeer, error) {
				return inbound.NewSudoku(&inbound.SudokuOption{BaseOption: base, Key: localProtocolPassword, DisableHTTPMask: true})
			}},
		{"trusttunnel-h2", "type: trusttunnel, username: fixture, password: " + localProtocolPassword + ", skip-cert-verify: true", false,
			func(*testing.T) (localProtocolPeer, error) {
				return inbound.NewTrustTunnel(&inbound.TrustTunnelOption{BaseOption: base,
					Users: []inbound.AuthUser{{Username: "fixture", Password: localProtocolPassword}}, Certificate: cert, PrivateKey: key})
			}},
		{"trusttunnel-quic", "type: trusttunnel, username: fixture, password: " + localProtocolPassword + ", quic: true, skip-cert-verify: true", false,
			func(*testing.T) (localProtocolPeer, error) {
				return inbound.NewTrustTunnel(&inbound.TrustTunnelOption{BaseOption: base, Network: []string{"udp"},
					Users: []inbound.AuthUser{{Username: "fixture", Password: localProtocolPassword}}, Certificate: cert, PrivateKey: key})
			}},
		{"gost-relay", "type: gost-relay, username: fixture, password: " + localProtocolPassword, false,
			func(*testing.T) (localProtocolPeer, error) { return &gostFixturePeer{}, nil }},
		{"masque-h3-l4proxy", masqueOptions, false, func(*testing.T) (localProtocolPeer, error) { return masquePeer, nil }},
	}
	engine := vpntun.NewEngine(&gate)
	for index, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			target, requests := httpOutboundTarget(t)
			remote := &localProtocolTunnel{tcp: target.Listener.Addr().String(), table: nat.New()}
			if tc.datagram {
				remote.udp = protocolUDPTarget(t)
			}
			peer, err := tc.peer(t)
			if err != nil {
				t.Fatal(err)
			}
			if err = peer.Listen(remote); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = peer.Close() })
			peerAddress, err := netip.ParseAddrPort(peer.Address())
			if err != nil || !peerAddress.Addr().IsLoopback() || peerAddress.Port() == 0 {
				t.Fatalf("peer did not bind loopback: %s %v", peer.Address(), err)
			}
			entry, reserved := mixedPortFixture(t)
			if err = reserved.Close(); err != nil {
				t.Fatal(err)
			}
			var generation = uint64(index + 1)
			t.Cleanup(func() { engine.Stop(generation) })
			prefix := fmt.Sprintf("mode: rule\nmixed-port: %d\nproxies: [{name: actual, server: 127.0.0.1, port: %d, udp: true, %s}]\n",
				entry.Port, peerAddress.Port(), tc.fields)
			input := []byte(prefix + "rules: ['MATCH,actual']\n")
			start := engine.StartProxy(generation, input, vpntun.ProxyOptions{Home: home, NetworkGeneration: 1})
			if start.State != "running" {
				t.Fatalf("ordinary entry: %+v", start)
			}
			queryProxy(t, "http", entry, target.URL+"/first", "received /first")
			queryProxy(t, "socks5", entry, target.URL+"/second", "received /second")
			if remote.streams.Load() != 2 || requests.Load() != 2 {
				t.Fatalf("proxy bypassed peer or target: %d %d", remote.streams.Load(), requests.Load())
			}
			if tc.datagram {
				queryProtocolUDP(t, entry, remote.udp)
				if remote.packets.Load() != 1 {
					t.Fatalf("peer saw %d datagrams", remote.packets.Load())
				}
			}
			oldProxy := tunnel.Proxies()["actual"]
			if tc.name == "tuic" {
				if reload := engine.Reload(generation, 1, []byte(fmt.Sprintf("mixed-port: %d\nrules: ['MATCH,DIRECT']\n", entry.Port))); !reload.Applied || reload.Generation != generation || reload.ProfileRevision != 2 {
					t.Fatalf("same-generation transition failed: %+v", reload)
				}
				addr := target.Listener.Addr().(*net.TCPAddr).AddrPort()
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel()
				metadata := &C.Metadata{DstIP: addr.Addr().Unmap(), DstPort: addr.Port()}
				if conn, err := oldProxy.DialContext(ctx, metadata); !errors.Is(err, tuicTypes.ClientClosed) {
					if conn != nil {
						_ = conn.Close()
					}
					t.Fatalf("replaced TUIC stream pool is still usable: %v", err)
				}
				if packetConn, err := oldProxy.ListenPacketContext(ctx, metadata); !errors.Is(err, tuicTypes.ClientClosed) {
					if packetConn != nil {
						_ = packetConn.Close()
					}
					t.Fatalf("replaced TUIC packet pool is still usable: %v", err)
				}
				queryProxy(t, "http", entry, target.URL+"/direct", "received /direct")
				if remote.streams.Load() != 2 || requests.Load() != 3 {
					t.Fatal("replacement used the retired proxy")
				}
				bad := fmt.Sprintf("mixed-port: %d\nproxies:\n"+
					"  - {type: anytls, name: allocated, server: 127.0.0.1, port: %d, password: fixture}\n"+
					"  - {type: gost-relay, name: invalid, server: 127.0.0.1, port: 0}\n"+
					"rules: ['MATCH,allocated']\n", entry.Port, peerAddress.Port())
				if failed := engine.Reload(generation, 2, []byte(bad)); failed.Applied || failed.State != "stopped" ||
					failed.Code != "RUN_RELOAD_PARSE_FAILED" {
					t.Fatalf("partially constructed replacement did not stop cleanly: %+v", failed)
				}
			}
			if stopped := engine.Stop(generation); stopped.State != "stopped" {
				t.Fatalf("owned transport did not stop: %+v", stopped)
			}
			if peer == masquePeer {
				if connections := masquePeer.connections.Load(); connections != 1 {
					t.Fatalf("two CONNECT streams used %d QUIC connections", connections)
				}
				select {
				case <-masquePeer.released:
				case <-time.After(2 * time.Second):
					t.Fatal("the peer still owns the old QUIC connection after Stop")
				}
			}
			assertPortReusable(t, entry)
		})
	}
}

// The pinned tree ships the Hysteria v1 client. Its Docker-based integration
// fixture is replaced here by a controlled QUIC peer using the same wire types.
type hysteriaFixturePeer struct {
	certificate tls.Certificate
	listener    *quic.Listener
}

func (p *hysteriaFixturePeer) Address() string { return p.listener.Addr().String() }
func (p *hysteriaFixturePeer) Close() error    { return p.listener.Close() }
func (p *hysteriaFixturePeer) Listen(target C.Tunnel) error {
	listener, err := quic.ListenAddr("127.0.0.1:0",
		&tls.Config{Certificates: []tls.Certificate{p.certificate}, NextProtos: []string{"hysteria"}},
		&quic.Config{EnableDatagrams: true})
	if err != nil {
		return err
	}
	p.listener = listener
	go func() {
		for {
			conn, err := listener.Accept(context.Background())
			if err != nil {
				return
			}
			go serveHysteriaFixture(conn, target)
		}
	}()
	return nil
}

func serveHysteriaFixture(conn *quic.Conn, target C.Tunnel) {
	defer conn.CloseWithError(0, "")
	ctx, cancel := context.WithTimeout(conn.Context(), 10*time.Second)
	defer cancel()
	control, err := conn.AcceptStream(ctx)
	if err != nil {
		return
	}
	defer control.Close()
	if hello, err := hysteria.ReadClientHello(control); err != nil || string(hello.Auth) != localProtocolPassword {
		return
	}
	if err := hysteria.WriteServerHello(control, hysteria.ServerHello{OK: true, SendBPS: 1250000, RecvBPS: 1250000}); err != nil {
		return
	}
	for {
		stream, err := conn.AcceptStream(ctx)
		if err != nil {
			return
		}
		go func() {
			defer stream.Close()
			req, err := hysteria.ReadClientRequest(stream)
			if err != nil || req.UDP {
				return
			}
			ip, err := netip.ParseAddr(req.Host)
			if err != nil || !ip.IsLoopback() {
				return
			}
			if err := hysteria.WriteServerResponse(stream, hysteria.ServerResponse{OK: true}); err != nil {
				return
			}
			target.HandleTCPConn(protocolStream{wire: stream, local: conn.LocalAddr(), remote: conn.RemoteAddr()},
				&C.Metadata{DstIP: ip, DstPort: req.Port})
		}()
	}
}

type wire interface {
	io.ReadWriteCloser
	SetDeadline(time.Time) error
	SetReadDeadline(time.Time) error
	SetWriteDeadline(time.Time) error
}

type protocolStream struct {
	wire
	local  net.Addr
	remote net.Addr
}

func (s protocolStream) LocalAddr() net.Addr  { return s.local }
func (s protocolStream) RemoteAddr() net.Addr { return s.remote }

// GOST has an outbound-only adapter in the pinned tree. Validate the relay's
// authenticated TCP request on a controlled peer before forwarding to the test origin.
type gostFixturePeer struct{ listener net.Listener }

func (p *gostFixturePeer) Address() string { return p.listener.Addr().String() }
func (p *gostFixturePeer) Close() error    { return p.listener.Close() }
func (p *gostFixturePeer) Listen(target C.Tunnel) error {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	p.listener = listener
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go serveGOSTFixture(conn, target)
		}
	}()
	return nil
}

func serveGOSTFixture(conn net.Conn, target C.Tunnel) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	var header [4]byte
	if _, err := io.ReadFull(conn, header[:]); err != nil || header[0] != 1 || header[1] != 1 {
		return
	}
	size := binary.BigEndian.Uint16(header[2:])
	if size > 256 {
		return
	}
	payload := make([]byte, size)
	if _, err := io.ReadFull(conn, payload); err != nil {
		return
	}
	auth := string([]byte{7}) + "fixture" + string([]byte{byte(len(localProtocolPassword))}) + localProtocolPassword
	var address netip.Addr
	var port uint16
	var authenticated, tcp bool
	for len(payload) >= 3 {
		kind, size := payload[0], int(binary.BigEndian.Uint16(payload[1:3]))
		payload = payload[3:]
		if size > len(payload) {
			return
		}
		value := payload[:size]
		payload = payload[size:]
		switch kind {
		case 1:
			authenticated = string(value) == auth
		case 2:
			if len(value) == 7 && value[0] == 1 {
				address = netip.AddrFrom4([4]byte(value[1:5]))
				port = binary.BigEndian.Uint16(value[5:7])
			}
		case 4:
			tcp = len(value) == 2 && binary.BigEndian.Uint16(value) == 0
		}
	}
	if !authenticated || !address.IsLoopback() || port == 0 || !tcp {
		return
	}
	if _, err := conn.Write([]byte{1, 0, 0, 0}); err != nil {
		return
	}
	target.HandleTCPConn(conn, &C.Metadata{DstIP: address, DstPort: port})
}

type masqueFixturePeer struct {
	certificate tls.Certificate
	packet      net.PacketConn
	server      *http3.Server
	connections atomic.Int32
	released    chan struct{}
}

func protocolMasquePeer(t *testing.T) (string, *masqueFixturePeer) {
	t.Helper()
	client, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	server, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalECPrivateKey(client)
	if err != nil {
		t.Fatal(err)
	}
	public, err := x509.MarshalPKIXPublicKey(&server.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := masque.GenerateCert(server)
	if err != nil {
		t.Fatal(err)
	}
	options := "type: masque, network: h3-l4proxy, private-key: " + base64.StdEncoding.EncodeToString(private) +
		", public-key: " + base64.StdEncoding.EncodeToString(public)
	return options, &masqueFixturePeer{certificate: tls.Certificate{Certificate: certificate, PrivateKey: server},
		released: make(chan struct{}, 1)}
}

func (p *masqueFixturePeer) Address() string { return p.packet.LocalAddr().String() }
func (p *masqueFixturePeer) Close() error {
	return errors.Join(p.server.Close(), p.packet.Close())
}
func (p *masqueFixturePeer) Listen(target C.Tunnel) error {
	packet, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	p.packet = packet
	p.server = &http3.Server{TLSConfig: &tls.Config{Certificates: []tls.Certificate{p.certificate}},
		Handler: http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			addr, err := netip.ParseAddrPort(request.Host)
			if err != nil || !addr.Addr().IsLoopback() || request.Method != http.MethodConnect {
				writer.WriteHeader(http.StatusBadRequest)
				return
			}
			remote, err := net.ResolveUDPAddr("udp4", request.RemoteAddr)
			if err != nil {
				writer.WriteHeader(http.StatusBadRequest)
				return
			}
			writer.WriteHeader(http.StatusOK)
			stream := writer.(http3.HTTPStreamer).HTTPStream()
			target.HandleTCPConn(protocolStream{wire: stream, local: packet.LocalAddr(), remote: remote},
				&C.Metadata{DstIP: addr.Addr().Unmap(), DstPort: addr.Port()})
		}), ConnContext: func(ctx context.Context, conn *quic.Conn) context.Context {
			p.connections.Add(1)
			go func() {
				<-conn.Context().Done()
				select {
				case p.released <- struct{}{}:
				default:
				}
			}()
			return ctx
		}}
	go func() { _ = p.server.Serve(packet) }()
	return nil
}

type localProtocolTunnel struct {
	tcp     string
	udp     string
	table   *nat.Table
	streams atomic.Int32
	packets atomic.Int32
}

func (p *localProtocolTunnel) NatTable() C.NatTable { return p.table }

func (p *localProtocolTunnel) HandleTCPConn(conn net.Conn, metadata *C.Metadata) {
	defer conn.Close()
	if metadata.RemoteAddress() != p.tcp {
		return
	}
	origin, err := net.DialTimeout("tcp", p.tcp, 3*time.Second)
	if err != nil {
		return
	}
	defer origin.Close()
	p.streams.Add(1)
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_ = origin.SetDeadline(time.Now().Add(5 * time.Second))
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = io.Copy(origin, conn)
		_ = origin.(*net.TCPConn).CloseWrite()
	}()
	_, _ = io.Copy(conn, origin)
	_ = conn.Close()
	<-done
}

func (p *localProtocolTunnel) HandleUDPPacket(packet C.UDPPacket, metadata *C.Metadata) {
	if p.udp == "" || metadata.RemoteAddress() != p.udp {
		packet.Drop()
		return
	}
	addr := metadata.UDPAddr()
	go func() {
		defer packet.Drop()
		origin, err := net.DialTimeout("udp", p.udp, time.Second)
		if err != nil {
			return
		}
		defer origin.Close()
		_ = origin.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err = origin.Write(packet.Data()); err != nil {
			return
		}
		buf := make([]byte, 128)
		n, err := origin.Read(buf)
		if err == nil {
			p.packets.Add(1)
			_, _ = packet.WriteBack(buf[:n], addr)
		}
	}()
}

func protocolUDPTarget(t *testing.T) string {
	t.Helper()
	listener, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		buf := make([]byte, 64)
		n, address, err := listener.ReadFrom(buf)
		if err == nil {
			_, _ = listener.WriteTo(append([]byte("echo "), buf[:n]...), address)
		}
	}()
	return listener.LocalAddr().String()
}

func queryProtocolUDP(t *testing.T, entry *net.TCPAddr, target string) {
	t.Helper()
	control, err := net.DialTimeout("tcp", entry.String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer control.Close()
	_ = control.SetDeadline(time.Now().Add(5 * time.Second))
	bound, err := socks5.ClientHandshake(control, socks5.ParseAddr("0.0.0.0:0"), socks5.CmdUDPAssociate, nil)
	if err != nil {
		t.Fatal(err)
	}
	peer, err := net.ResolveUDPAddr("udp4", bound.String())
	if err != nil {
		t.Fatal(err)
	}
	if peer.IP.IsUnspecified() {
		peer.IP = entry.IP
	}
	udp, err := net.DialUDP("udp4", nil, peer)
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	_ = udp.SetDeadline(time.Now().Add(5 * time.Second))
	wire, err := socks5.EncodeUDPPacket(socks5.ParseAddr(target), []byte("fixture"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = udp.Write(wire); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 128)
	count, err := udp.Read(reply)
	if err != nil {
		t.Fatalf("peer did not return datagram: %v", err)
	}
	source, data, err := socks5.DecodeUDPPacket(reply[:count])
	if err != nil || source.String() != target || string(data) != "echo fixture" {
		t.Fatalf("unexpected reply source or payload: %s %q %v", source, data, err)
	}
}

func protocolTestCertificate(t *testing.T) (cert, key string) {
	t.Helper()
	public, secret, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}}
	data, err := x509.CreateCertificate(rand.Reader, template, template, public, secret)
	if err != nil {
		t.Fatal(err)
	}
	secretData, err := x509.MarshalPKCS8PrivateKey(secret)
	if err != nil {
		t.Fatal(err)
	}
	cert = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: data}))
	key = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: secretData}))
	return strings.TrimSpace(cert), strings.TrimSpace(key)
}
