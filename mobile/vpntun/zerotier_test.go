//go:build with_gvisor && !no_zerotier

package vpntun_test

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/dialer"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/mobile/profile"
	"github.com/metacubex/mihomo/mobile/protection"
	"github.com/metacubex/mihomo/mobile/vpntun"
	"github.com/metacubex/mihomo/transport/socks5"
	"github.com/metacubex/mihomo/tunnel"
	"github.com/metacubex/mipstack"
	zt "github.com/metacubex/zerotier-go"
	"github.com/metacubex/zerotier-go/iplink"
)

func TestFixedZeroTierRoutesPublicAdHocThroughAnIndependentPlanet(t *testing.T) {
	home := vpnTestHome(t, 55*time.Second)
	if home == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 38*time.Second)
	defer cancel()
	var gate protection.Gate
	if code := gate.InstallDialerHook(); code != protection.Success {
		t.Fatalf("install physical socket gate: %d", code)
	}
	dialer.DefaultSocketHook = func(network, address string, conn syscall.RawConn) error {
		host, _, err := net.SplitHostPort(address)
		ip, _ := netip.ParseAddr(host)
		if err != nil || !ip.IsLoopback() && !(strings.HasPrefix(network, "udp") && (host == "" || ip.IsUnspecified())) {
			return fmt.Errorf("fixture blocks a non-loopback socket %s %s", network, address)
		}
		return gate.SocketControl(network, address, conn)
	}
	publishTestNetwork(t, 1)
	const networkID = 0xff0000ffff000000
	rootEndpoint := netip.MustParseAddrPort("192.0.2.28:29993")
	clientEndpoint := netip.MustParseAddrPort("192.0.2.29:29993")
	root, err := zt.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	client, err := zt.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	peerIP := zt.SixPlaneAddress(networkID, root.Address())
	clientIP := zt.SixPlaneAddress(networkID, client.Address())
	world := zt.World{
		Type: zt.WorldTypePlanet, ID: 0x43424f58313238, Timestamp: 1, UpdatesMustBeSignedBy: root.PublicKey(),
		Roots: []zt.WorldRoot{{Identity: root, Endpoints: []netip.AddrPort{rootEndpoint}}},
	}
	unsigned, err := world.AppendTo(nil, true)
	if err != nil {
		t.Fatal(err)
	}
	world.Signature, err = root.Sign(unsigned)
	if err != nil {
		t.Fatal(err)
	}
	binaryWorld, err := world.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	const id = "configuration-zerotier-fixture"
	files := profile.ReferencedFileRoot(home, id)
	if err = os.MkdirAll(files, 0700); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(files, "fixture.planet"), binaryWorld, 0600); err != nil {
		t.Fatal(err)
	}

	// The protocol rejects 127/8 as a physical peer path. The configured
	// SOCKS transport maps two TEST-NET addresses into this process only.
	relay := newZeroTierPacketRelay(t, rootEndpoint, clientEndpoint)
	defer func() {
		t.Logf("fixture physical datagrams into peer=%d, from peer=%d, encrypted=%d, invalid=%d",
			relay.received.Load(), relay.sent.Load(), relay.encrypted.Load(), relay.invalid.Load())
	}()
	stack, err := mipstack.New(mipstack.Config{LocalAddresses: []netip.Prefix{peerIP}, MTU: 1280})
	if err != nil {
		t.Fatal(err)
	}
	defer stack.Close()
	if err = stack.Start(); err != nil {
		t.Fatal(err)
	}
	var link *iplink.Link
	configured := make(chan error, 1)
	peer, err := zt.NewNode(zt.NodeConfig{
		Identity: root, Planet: &world, Store: zt.NewMemoryStore(), Sender: zt.WireSenderFunc(relay.send),
		PathCheck: func(_ zt.Address, _ int64, remote netip.AddrPort) bool {
			return remote == clientEndpoint
		},
		OnNetworkConfig: func(configuration zt.NetworkConfigData) {
			err := link.ApplyNetworkConfig(configuration)
			select {
			case configured <- err:
			default:
			}
		},
		OnFrame: func(frame zt.Frame) {
			packet, err := link.HandleFrame(frame)
			if err == nil && len(packet) != 0 {
				_, _ = stack.Write([][]byte{packet}, 0)
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	link, err = iplink.New(networkID, peer)
	if err != nil {
		t.Fatal(err)
	}
	if err = peer.Join(networkID); err != nil {
		t.Fatal(err)
	}
	select {
	case err = <-configured:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("independent peer did not configure its public ad-hoc address")
	}
	relay.start(peer)
	var peerWorkers sync.WaitGroup
	peerWorkers.Add(3)
	go func() {
		defer peerWorkers.Done()
		peer.RunBackgroundTasks(ctx)
	}()
	go func() {
		defer peerWorkers.Done()
		link.RunBackgroundTasks(ctx)
	}()
	go func() {
		defer peerWorkers.Done()
		buffers := [][]byte{make([]byte, 65535)}
		sizes := make([]int, 1)
		for {
			count, err := stack.Read(buffers, sizes, 0)
			if err != nil {
				return
			}
			for i := 0; i < count; i++ {
				_ = link.WritePacket(buffers[i][:sizes[i]])
			}
		}
	}()
	defer func() {
		cancel()
		relay.close()
		_ = stack.Close()
		peerWorkers.Wait()
	}()
	tcp, err := stack.ListenTCP(ctx, "tcp6", netip.AddrPortFrom(peerIP.Addr(), 4320))
	if err != nil {
		t.Fatal(err)
	}
	seen := make(chan string, 1)
	origin := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case seen <- r.RemoteAddr:
		default:
		}
		_, _ = io.WriteString(w, "actual public ad-hoc ZeroTier")
	})}
	defer origin.Close()
	go func() { _ = origin.Serve(tcp) }()

	entry, reserved := mixedPortFixture(t)
	if err = reserved.Close(); err != nil {
		t.Fatal(err)
	}
	raw := []byte(fmt.Sprintf(`mixed-port: %d
ipv6: true
log-level: debug
proxies:
  - {name: loopback-transport, type: socks5, server: 127.0.0.1, port: %d, udp: true}
  - name: actual-zt
    type: zerotier
    network: '%016x'
    identity-secret: %q
    planet: fixture.planet
    dialer-proxy: loopback-transport
    tcp-fallback-mode: disable
    udp: true
rules: ['MATCH,actual-zt']
`, entry.Port, relay.control.Addr().(*net.TCPAddr).Port, uint64(networkID), client.SecretString()))
	engine := vpntun.NewEngine(&gate)
	defer engine.Stop(1)
	options := vpntun.ProxyOptions{Home: home, ConfigurationID: id, NetworkGeneration: 1}
	if started := engine.StartProxy(1, raw, options); started.State != "running" {
		t.Fatalf("ordinary ZeroTier entry: %+v", started)
	}
	transport := &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: entry.String()}), DisableKeepAlives: true}
	defer transport.CloseIdleConnections()
	httpClient := &http.Client{Transport: transport, Timeout: 12 * time.Second}
	response, err := httpClient.Get("http://" + tcp.Addr().String() + "/zero")
	if err != nil {
		_, authorized := peer.PeerIdentity(client.Address())
		t.Fatalf("private HTTP service transfer: %v, authenticated peer: %v", err, authorized)
	}
	body, err := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if err != nil || response.StatusCode != http.StatusOK || string(body) != "actual public ad-hoc ZeroTier" {
		t.Fatalf("unexpected ZeroTier response: %d %q %v", response.StatusCode, body, err)
	}
	select {
	case remote := <-seen:
		address, err := netip.ParseAddrPort(remote)
		if err != nil || address.Addr() != clientIP.Addr() {
			t.Fatalf("peer observed a different overlay TCP source: %s", remote)
		}
	default:
		t.Fatal("independent ZeroTier peer did not receive the ordinary HTTP request")
	}
	if peerIdentity, ok := peer.PeerIdentity(client.Address()); !ok || peerIdentity.PublicKey() != client.PublicKey() {
		t.Fatal("independent peer did not authenticate the configured product identity")
	}
	udp, err := stack.ListenUDP(ctx, "udp6", netip.AddrPortFrom(peerIP.Addr(), 4321))
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	go func() {
		buffer := make([]byte, 128)
		if count, source, err := udp.ReadFrom(buffer); err == nil {
			_, _ = udp.WriteTo(append([]byte("echo "), buffer[:count]...), source)
		}
	}()
	queryProtocolUDP(t, entry, udp.LocalAddr().String())
	if relay.encrypted.Load() == 0 || relay.invalid.Load() != 0 {
		t.Fatalf("unexpected relay state: encrypted %d, invalid %d", relay.encrypted.Load(), relay.invalid.Load())
	}
	missing := []byte(strings.Replace(string(raw), "fixture.planet", "missing.planet", 1))
	if receipt := engine.Reload(1, 1, missing); receipt.Applied || receipt.State != "running" || receipt.ProfileRevision != 1 ||
		receipt.Code != "PROFILE_ZEROTIER_PLANET_UNAVAILABLE" {
		t.Fatalf("missing replacement disrupted the current ZeroTier run: %+v", receipt)
	}
	queryProxy(t, "http", entry, "http://"+tcp.Addr().String()+"/retained", "actual public ad-hoc ZeroTier")
	entryAdapter := tunnel.Proxies()["actual-zt"]
	if stopped := engine.Stop(1); stopped.State != "stopped" {
		t.Fatalf("ZeroTier stop: %+v", stopped)
	}
	if conn, err := entryAdapter.DialContext(ctx, &C.Metadata{DstIP: peerIP.Addr(), DstPort: 4320}); err == nil {
		_ = conn.Close()
		t.Fatal("closed ZeroTier outbound continued forwarding")
	}
	select {
	case <-relay.controlEnded:
	case <-time.After(3 * time.Second):
		t.Fatal("the stopped run still owned its physical SOCKS association")
	}
	assertPortReusable(t, entry)
	t.Log("independent generated planet authenticated encrypted ZeroTier packets, TCP HTTP and SOCKS UDP; stop released the association and entry")

	if state := engine.StartProxy(2, missing, options); state.State != "stopped" || state.Code != "PROFILE_ZEROTIER_PLANET_UNAVAILABLE" {
		t.Fatalf("missing independent trust anchor was accepted: %+v", state)
	}
	assertPortReusable(t, entry)
}

type zeroTierPacketRelay struct {
	control       net.Listener
	socket        *net.UDPConn
	rootAlias     netip.AddrPort
	clientAlias   netip.AddrPort
	controlEnded  chan struct{}
	workers       sync.WaitGroup
	mu            sync.Mutex
	clientSocket  netip.AddrPort
	controlSocket net.Conn
	closed        bool
	received      atomic.Int32
	sent          atomic.Int32
	encrypted     atomic.Int32
	invalid       atomic.Int32
}

func newZeroTierPacketRelay(t *testing.T, root, client netip.AddrPort) *zeroTierPacketRelay {
	t.Helper()
	addr, socket := mixedPortFixture(t)
	control, err := net.ListenTCP("tcp4", addr)
	if err != nil {
		_ = socket.Close()
		t.Fatal(err)
	}
	relay := &zeroTierPacketRelay{control: control, socket: socket, rootAlias: root, clientAlias: client,
		controlEnded: make(chan struct{})}
	t.Cleanup(relay.close)
	return relay
}

func (r *zeroTierPacketRelay) start(peer *zt.Node) {
	r.workers.Add(2)
	go func() {
		defer r.workers.Done()
		defer close(r.controlEnded)
		control, err := r.control.Accept()
		if err != nil {
			return
		}
		defer control.Close()
		r.mu.Lock()
		if r.closed {
			r.mu.Unlock()
			return
		}
		r.controlSocket = control
		r.mu.Unlock()
		if _, command, _, err := socks5.ServerHandshake(control, nil); err != nil || command != socks5.CmdUDPAssociate {
			r.invalid.Add(1)
			return
		}
		_, _ = io.Copy(io.Discard, control)
	}()
	go func() {
		defer r.workers.Done()
		buffer := make([]byte, 65535)
		for {
			size, remote, err := r.socket.ReadFromUDPAddrPort(buffer)
			if err != nil {
				return
			}
			destination, packet, err := socks5.DecodeUDPPacket(buffer[:size])
			if err != nil || !remote.Addr().IsLoopback() || destination.String() != r.rootAlias.String() {
				r.invalid.Add(1)
				continue
			}
			r.mu.Lock()
			r.clientSocket = remote
			r.mu.Unlock()
			r.received.Add(1)
			if wire, err := zt.ParsePacket(packet); err == nil &&
				(wire.Cipher() == zt.CipherSuiteC25519Poly1305Salsa2012 || wire.Cipher() == zt.CipherSuiteAESGMACSIV) {
				r.encrypted.Add(1)
			}
			_ = peer.ProcessWirePacket(1, r.clientAlias, packet, time.Now())
		}
	}()
}

func (r *zeroTierPacketRelay) send(_ int64, target netip.AddrPort, packet []byte) error {
	if target != r.clientAlias {
		r.invalid.Add(1)
		return fmt.Errorf("unexpected independent ZeroTier route %s", target)
	}
	r.mu.Lock()
	remote := r.clientSocket
	r.mu.Unlock()
	if !remote.IsValid() {
		return fmt.Errorf("loopback association is not ready")
	}
	wire, err := socks5.EncodeUDPPacket(socks5.AddrFromStdAddrPort(r.rootAlias), packet)
	if err != nil {
		return err
	}
	_, err = r.socket.WriteToUDPAddrPort(wire, remote)
	if err == nil {
		r.sent.Add(1)
	}
	return err
}

func (r *zeroTierPacketRelay) close() {
	_ = r.control.Close()
	_ = r.socket.Close()
	r.mu.Lock()
	r.closed = true
	if r.controlSocket != nil {
		_ = r.controlSocket.Close()
	}
	r.mu.Unlock()
	r.workers.Wait()
}
