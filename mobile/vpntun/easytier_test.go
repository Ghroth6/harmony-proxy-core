//go:build with_gvisor && !no_easytier

package vpntun_test

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	corehost "github.com/easytier/easytier/easytier-go"
	"github.com/easytier/easytier/easytier-go/platform"
	"github.com/easytier/easytier/easytier-go/platform/netstd"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/mobile/protection"
	"github.com/metacubex/mihomo/mobile/vpntun"
	"github.com/metacubex/mihomo/tunnel"
	"github.com/metacubex/mipstack"
)

func TestFixedEasyTierUsesTheIndependentPrivatePeer(t *testing.T) {
	home := vpnTestHome(t, 35*time.Second)
	if home == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	var gate protection.Gate
	if code := gate.InstallDialerHook(); code != protection.Success {
		t.Fatalf("install fixed socket hook: %d", code)
	}
	publishTestNetwork(t, 1)
	allowHandshake := make(chan struct{})
	sockets := &easyTierLoopbackSockets{allowHandshake: allowHandshake}
	peer, err := corehost.New(ctx, corehost.Options{Platform: platform.Services{Sockets: sockets}})
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close(ctx)
	const networkName = "spec98-isolated"
	const networkSecret = "scope-test-fixture"
	const serverIP = "198.18.118.2"
	peerConfig, err := corehost.NewInstanceConfigBuilder(networkName).NetworkSecret(networkSecret).
		Hostname("spec98-peer").IPv4(netip.MustParsePrefix(serverIP + "/24")).
		AddListeners("tcp://127.0.0.1:0").STUNServers().STUNServersV6().P2P(corehost.P2PPolicy{Disable: true}).Build()
	if err != nil {
		t.Fatal(err)
	}
	server, err := peer.CreateInstance(ctx, peerConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close(ctx)
	if err = server.Start(ctx); err != nil {
		t.Fatal(err)
	}
	target := waitForEasyTierTCP(t, ctx, server)
	var requests atomic.Int32
	httpTarget := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		_, _ = fmt.Fprint(w, "from EasyTier "+r.URL.Path)
	})}
	defer httpTarget.Close()
	go func() { _ = httpTarget.Serve(target) }()
	entry, reservation := mixedPortFixture(t)
	if err = reservation.Close(); err != nil {
		t.Fatal(err)
	}
	port := sockets.port.Load()
	if port == 0 {
		t.Fatal("EasyTier peer has no loopback transport")
	}
	input := []byte(fmt.Sprintf("mixed-port: %d\nproxies:\n"+
		"  - name: actual-et\n    type: easytier\n    network-name: %s\n    network-secret: %s\n"+
		"    ipv4: 198.18.118.10/24\n    peers: ['tcp://127.0.0.1:%d']\n    no-listener: true\n"+
		"    stun-servers: []\n    stun-servers-v6: []\n    disable-p2p: true\n    accept-dns: false\n    udp: true\n"+
		"proxy-groups: [{name: selected, type: select, proxies: [actual-et]}]\nrules: ['MATCH,selected']\n", entry.Port, networkName, networkSecret, port))
	engine := vpntun.NewEngine(&gate)
	defer engine.Stop(1)
	if started := engine.StartProxy(1, input, vpntun.ProxyOptions{Home: home, NetworkGeneration: 1}); started.State != "running" {
		t.Fatalf("ordinary EasyTier entry: %+v", started)
	}
	tcpPort := target.Addr().(*net.TCPAddr).Port
	// A newly selected overlay can take longer than a normal TCP dial to join.
	// Issue one request while the first physical handshake is still pending.
	time.AfterFunc(C.DefaultTCPTimeout+time.Second, func() { close(allowHandshake) })
	queryProxyWithTimeout(t, "socks5", entry, fmt.Sprintf("http://%s:%d/peer", serverIP, tcpPort), "from EasyTier /peer", 20*time.Second)
	if requests.Load() != 1 {
		t.Fatalf("private peer saw %d TCP requests", requests.Load())
	}
	if C.InitialDialTimeout(tunnel.Proxies()["actual-et"].Adapter()) != 0 {
		t.Fatal("established overlay still extends the ordinary TCP timeout")
	}
	invalid := []byte(strings.Replace(string(input), "proxies:\n", "proxies:\n  - {name: unsupported, type: hysteria, server: 127.0.0.1, port: 1, protocol: faketcp, up: 10 Mbps, down: 10 Mbps}\n", 1))
	if reload := engine.Reload(1, 1, invalid); reload.Applied || reload.State != "running" || reload.Code != "PROFILE_HYSTERIA_FAKE_TCP_UNAVAILABLE" {
		t.Fatalf("invalid EasyTier replacement changed the running policy: %+v", reload)
	}
	queryProxy(t, "http", entry, fmt.Sprintf("http://%s:%d/retained", serverIP, tcpPort), "from EasyTier /retained")
	echo := easyTierUDPEcho(t, ctx, server, netip.MustParseAddr(serverIP))
	queryProtocolUDP(t, entry, echo)
	runningProxy := tunnel.Proxies()["actual-et"]
	if stopped := engine.Stop(1); stopped.State != "stopped" {
		t.Fatalf("ordinary EasyTier did not stop: %+v", stopped)
	}
	metadata := &C.Metadata{DstIP: netip.MustParseAddr(serverIP), DstPort: uint16(tcpPort)}
	if conn, err := runningProxy.DialContext(ctx, metadata); err == nil {
		_ = conn.Close()
		t.Fatal("retired EasyTier route resumed forwarding")
	}
	if packet, err := runningProxy.ListenPacketContext(ctx, metadata); err == nil {
		_ = packet.Close()
		t.Fatal("retired EasyTier route opened a new UDP socket")
	}
	assertPortReusable(t, entry)
}

// Consume the peer's TUN plane as a normal remote IP host. A second passive
// EasyTier ListenPacket socket only accepts an already-established UDP flow.
func easyTierUDPEcho(t *testing.T, ctx context.Context, server *corehost.Instance, address netip.Addr) string {
	t.Helper()
	stack, err := mipstack.New(mipstack.Config{LocalAddresses: []netip.Prefix{netip.PrefixFrom(address, 24)}, MTU: 1280})
	if err != nil {
		t.Fatal(err)
	}
	if err = stack.Start(); err != nil {
		stack.Close()
		t.Fatal(err)
	}
	socket, err := stack.ListenUDP(ctx, "udp4", netip.AddrPortFrom(address, 4321))
	if err != nil {
		stack.Close()
		t.Fatal(err)
	}
	peerCtx, stop := context.WithCancel(ctx)
	var workers sync.WaitGroup
	workers.Add(3)
	go func() {
		defer workers.Done()
		for {
			packet, err := server.ReceivePacket(peerCtx)
			if err != nil {
				return
			}
			if _, err = stack.Write([][]byte{packet}, 0); err != nil {
				return
			}
		}
	}()
	go func() {
		defer workers.Done()
		buffer := [][]byte{make([]byte, 65535)}
		sizes := make([]int, 1)
		for {
			count, err := stack.Read(buffer, sizes, 0)
			if err != nil {
				return
			}
			if count == 1 {
				if err = server.SendPacket(peerCtx, buffer[0][:sizes[0]]); err != nil {
					return
				}
			}
		}
	}()
	go func() {
		defer workers.Done()
		var data [128]byte
		n, source, err := socket.ReadFrom(data[:])
		if err == nil {
			_, _ = socket.WriteTo(append([]byte("echo "), data[:n]...), source)
		}
	}()
	t.Cleanup(func() {
		stop()
		socket.Close()
		stack.Close()
		workers.Wait()
	})
	return socket.LocalAddr().String()
}

func waitForEasyTierTCP(t *testing.T, ctx context.Context, server *corehost.Instance) net.Listener {
	t.Helper()
	timer := time.NewTicker(50 * time.Millisecond)
	defer timer.Stop()
	for {
		listener, err := server.Listen("tcp4", ":0")
		if err == nil {
			return listener
		}
		select {
		case <-ctx.Done():
			t.Fatalf("private EasyTier listener did not become ready: %v", err)
		case <-timer.C:
		}
	}
}

type easyTierLoopbackSockets struct {
	netstd.SocketFactory
	port           atomic.Int32
	allowHandshake <-chan struct{}
}

type delayedEasyTierListener struct {
	net.Listener
	ready <-chan struct{}
}

func (l *delayedEasyTierListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err == nil {
		<-l.ready
	}
	return conn, err
}

func (p *easyTierLoopbackSockets) ConnectTCP(ctx context.Context, options platform.TCPConnectOptions) (net.Conn, error) {
	if options.RemoteAddr == nil || !options.RemoteAddr.IP.IsLoopback() {
		return nil, fmt.Errorf("test peer only authorizes loopback")
	}
	return p.SocketFactory.ConnectTCP(ctx, options)
}

func (p *easyTierLoopbackSockets) BindUDP(ctx context.Context, options platform.UDPBindOptions) (net.PacketConn, error) {
	if options.LocalAddr == nil || options.LocalAddr.IP.IsUnspecified() {
		local := net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}
		if options.LocalAddr != nil {
			local.Port = options.LocalAddr.Port
		}
		options.LocalAddr = &local
	}
	if !options.LocalAddr.IP.IsLoopback() {
		return nil, fmt.Errorf("test peer only binds loopback")
	}
	return p.SocketFactory.BindUDP(ctx, options)
}

func (p *easyTierLoopbackSockets) ListenTCP(ctx context.Context, options platform.TCPListenOptions) (net.Listener, error) {
	if options.Bind.LocalAddr == nil || !options.Bind.LocalAddr.IP.IsLoopback() {
		return nil, fmt.Errorf("test peer only listens on loopback")
	}
	listener, err := p.SocketFactory.ListenTCP(ctx, options)
	if err == nil {
		p.port.Store(int32(listener.Addr().(*net.TCPAddr).Port))
		if p.allowHandshake != nil {
			return &delayedEasyTierListener{Listener: listener, ready: p.allowHandshake}, nil
		}
	}
	return listener, err
}
