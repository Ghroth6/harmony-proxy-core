//go:build with_gvisor && !no_tailscale

package vpntun_test

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"
	"github.com/metacubex/mihomo/component/dialer"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/mobile/protection"
	"github.com/metacubex/mihomo/mobile/vpntun"
	"github.com/metacubex/mihomo/tunnel"
	"github.com/metacubex/tailscale/control/controlbase"
	"github.com/metacubex/tailscale/control/controlhttp/controlhttpcommon"
	"github.com/metacubex/tailscale/envknob"
	"github.com/metacubex/tailscale/net/netmon"
	"github.com/metacubex/tailscale/tailcfg"
	"github.com/metacubex/tailscale/tsnet"
	"github.com/metacubex/tailscale/types/key"
	"golang.org/x/net/http2"
)

const (
	tailscaleRunIP  = "100.122.61.1"
	tailscalePeerIP = "100.122.61.2"
)

func TestFixedTailscaleRoutesToTheLoopbackPrivatePeer(t *testing.T) {
	home := vpnTestHome(t, 40*time.Second)
	if home == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 28*time.Second)
	defer cancel()
	envknob.Setenv("TS_ASSUME_NETWORK_UP_FOR_TEST", "true")
	envknob.Setenv("TS_DISABLE_PORTMAPPER", "true")
	envknob.Setenv("TS_PANIC_IF_HIT_MAIN_CONTROL", "true")
	netmon.RegisterInterfaceGetter(func() ([]netmon.Interface, error) {
		return []netmon.Interface{{
			Interface: &net.Interface{Index: 1, Name: "fixture-loopback", MTU: 65536, Flags: net.FlagUp | net.FlagLoopback},
			AltAddrs:  []net.Addr{&net.IPNet{IP: net.IPv4(127, 0, 0, 1), Mask: net.CIDRMask(8, 32)}},
		}}, nil
	})
	var gate protection.Gate
	if code := gate.InstallDialerHook(); code != protection.Success {
		t.Fatalf("install the core socket hook: %d", code)
	}
	var disallowed atomic.Int32
	dialer.DefaultSocketHook = func(network, address string, conn syscall.RawConn) error {
		ip, err := socketAddressIP(address)
		// The product opens its WireGuard UDP socket on a wildcard. The
		// fixture map below only distributes loopback endpoints and no DERP.
		host, _, splitErr := net.SplitHostPort(address)
		wildcardPacket := splitErr == nil && strings.HasPrefix(network, "udp") && (host == "" || ip.IsUnspecified())
		if (err != nil || !ip.IsLoopback()) && !wildcardPacket {
			disallowed.Add(1)
			return fmt.Errorf("fixture rejects physical socket %s %s", network, address)
		}
		return gate.SocketControl(network, address, conn)
	}
	publishTestNetwork(t, 1)
	controller := &tailscaleFixtureControl{
		controlKey: key.NewMachine(),
		nodes:      make(map[key.MachinePublic]tailcfg.Node),
		changed:    make(chan struct{}),
	}
	control := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		controller.serve(ctx, w, r)
	}))
	defer control.Close()

	entry, reserve := mixedPortFixture(t)
	if err := reserve.Close(); err != nil {
		t.Fatal(err)
	}
	raw := []byte(fmt.Sprintf(`mixed-port: %d
log-level: debug
proxies:
  - name: actual-ts
    type: tailscale
    hostname: fixed-runtime
    auth-key: fixture-runtime-key
    control-url: %q
    state-dir: fixture-runtime-state
    udp: true
rules: ['MATCH,actual-ts']
`, entry.Port, control.URL))
	engine := vpntun.NewEngine(&gate)
	defer engine.Stop(1)
	if started := engine.StartProxy(1, raw, vpntun.ProxyOptions{Home: home, NetworkGeneration: 1}); started.State != "running" {
		t.Fatalf("ordinary Tailscale entry: %+v", started)
	}

	peer := &tsnet.Server{
		Dir: t.TempDir(), Hostname: "independent-peer", AuthKey: "fixture-peer-key", ControlURL: control.URL,
		UserLogf: t.Logf, Logf: t.Logf,
		SystemDialer: func(ctx context.Context, network, address string) (net.Conn, error) {
			if ip, err := socketAddressIP(address); err != nil || !ip.IsLoopback() {
				disallowed.Add(1)
				return nil, errors.New("fixture peer only dials loopback")
			}
			return (&net.Dialer{}).DialContext(ctx, network, address)
		},
		SystemPacketListener: func(ctx context.Context, network, address string) (net.PacketConn, error) {
			_, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, err
			}
			host := "127.0.0.1"
			if network == "udp6" {
				host = "::1"
			}
			return (&net.ListenConfig{}).ListenPacket(ctx, network, net.JoinHostPort(host, port))
		},
	}
	if err := peer.Start(); err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	peerAPI, err := peer.LocalClient()
	if err != nil {
		t.Fatal(err)
	}
	// With DERP disabled, starting alone cannot make either peer Running.
	// A peer-initiated encrypted TSMP ping establishes real connectivity.
	pingDone := make(chan struct{})
	go func() {
		ip := netip.MustParseAddr(tailscaleRunIP)
		mode := tailcfg.PingDisco
		for ctx.Err() == nil {
			attempt, done := context.WithTimeout(ctx, 700*time.Millisecond)
			result, err := peerAPI.Ping(attempt, ip, mode)
			done()
			if err == nil && result != nil && result.Err == "" {
				if mode == tailcfg.PingDisco {
					mode = tailcfg.PingTSMP
					continue
				}
				close(pingDone)
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(100 * time.Millisecond):
			}
		}
	}()
	target, err := peer.Listen("tcp", net.JoinHostPort(tailscalePeerIP, "4318"))
	if err != nil {
		t.Fatal(err)
	}
	requests := make(chan string, 4)
	origin := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests <- r.RemoteAddr
		_, _ = io.WriteString(w, "private Tailscale response")
	})}
	defer origin.Close()
	go func() { _ = origin.Serve(target) }()
	proxyURL := &url.URL{Scheme: "http", Host: entry.String()}
	transport := &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: true}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 2 * time.Second}
	requestURL := "http://" + target.Addr().String() + "/tailscale"
	for {
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, requestURL, nil)
		if err != nil {
			t.Fatal(err)
		}
		response, err := client.Do(request)
		if response != nil {
			body, readErr := io.ReadAll(response.Body)
			_ = response.Body.Close()
			if readErr == nil && response.StatusCode == http.StatusOK && string(body) == "private Tailscale response" {
				break
			}
		}
		select {
		case <-ctx.Done():
			t.Fatalf("product route could not reach independent peer: %v; %s", err, controller.summary())
		case <-time.After(50 * time.Millisecond):
		}
	}
	select {
	case remote := <-requests:
		if ip, err := socketAddressIP(remote); err != nil || ip.String() != tailscaleRunIP {
			t.Fatalf("the origin saw a different virtual source: %s", remote)
		}
	default:
		t.Fatal("the independent peer did not observe the actual request")
	}
	select {
	case <-pingDone:
	case <-ctx.Done():
		t.Fatal("independent peer did not observe the encrypted ping reply")
	}
	if v4, _ := peer.TailscaleIPs(); v4.String() != tailscalePeerIP {
		t.Fatalf("peer was assigned a different private address: %s", v4)
	}
	peerUDP, err := peer.ListenPacket("udp4", net.JoinHostPort(tailscalePeerIP, "4319"))
	if err != nil {
		t.Fatal(err)
	}
	defer peerUDP.Close()
	datagrams := make(chan string, 1)
	go func() {
		buffer := make([]byte, 128)
		count, source, err := peerUDP.ReadFrom(buffer)
		if err == nil {
			_, _ = peerUDP.WriteTo(append([]byte("echo "), buffer[:count]...), source)
			datagrams <- source.String()
		}
	}()
	queryProtocolUDP(t, entry, peerUDP.LocalAddr().String())
	select {
	case remote := <-datagrams:
		if ip, err := socketAddressIP(remote); err != nil || ip.String() != tailscaleRunIP {
			t.Fatalf("the peer saw a different UDP source: %s", remote)
		}
	case <-ctx.Done():
		t.Fatal("independent peer did not observe the actual SOCKS datagram")
	}
	runtimeAdapter := tunnel.Proxies()["actual-ts"]
	if runtimeAdapter == nil {
		t.Fatal("missing live Tailscale adapter")
	}
	if stop := engine.Stop(1); stop.State != "stopped" {
		t.Fatalf("stop: %+v", stop)
	}
	if conn, err := runtimeAdapter.DialContext(ctx, &C.Metadata{DstIP: netip.MustParseAddr(tailscalePeerIP), DstPort: 4318}); err == nil {
		_ = conn.Close()
		t.Fatal("retired Tailscale adapter started a session")
	}
	assertPortReusable(t, entry)
	controller.assertStopped(t)
	t.Log("independent peer received ordinary HTTP and SOCKS UDP through its private Tailscale address; old listener and WireGuard socket reused")

	badRegistration := strings.ReplaceAll(string(raw), "fixture-runtime-key", "fixture-rejected-key")
	badRegistration = strings.ReplaceAll(badRegistration, "fixture-runtime-state", "fixture-rejected-state")
	if started := engine.StartProxy(2, []byte(badRegistration), vpntun.ProxyOptions{Home: home, NetworkGeneration: 1}); started.State != "running" {
		t.Fatalf("start rejected-key fixture listener: %+v", started)
	}
	defer engine.Stop(2)
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, requestURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	response, _ := client.Do(request)
	if response != nil {
		_ = response.Body.Close()
		if response.StatusCode == http.StatusOK {
			t.Fatal("rejected registration reached the independent peer")
		}
	}
	if controller.denied.Load() == 0 {
		t.Fatal("failure did not come from the independent controller")
	}
	if stop := engine.Stop(2); stop.State != "stopped" {
		t.Fatalf("rejected registration did not stop: %+v", stop)
	}
	assertPortReusable(t, entry)
	t.Log("the independent controller rejected the explicit bad key; the second run released the entry after stop")
	if disallowed.Load() != 0 {
		t.Fatalf("%d sockets attempted to leave the loopback fixture", disallowed.Load())
	}
}

func socketAddressIP(address string) (netip.Addr, error) {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return netip.Addr{}, err
	}
	return netip.ParseAddr(host)
}

type tailscaleFixtureControl struct {
	controlKey key.MachinePrivate
	mu         sync.Mutex
	nodes      map[key.MachinePublic]tailcfg.Node
	changed    chan struct{}
	denied     atomic.Int32
}

func (c *tailscaleFixtureControl) serve(ctx context.Context, w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/key":
		_ = json.NewEncoder(w).Encode(tailcfg.OverTLSPublicKeyResponse{PublicKey: c.controlKey.Public()})
	case r.Method == http.MethodPost && r.URL.Path == "/ts2021":
		initial, err := base64.StdEncoding.DecodeString(r.Header.Get(controlhttpcommon.HandshakeHeaderName))
		if err != nil || len(initial) == 0 || r.Header.Get("Upgrade") != controlhttpcommon.UpgradeHeaderValue {
			http.Error(w, "invalid fixture handshake", http.StatusBadRequest)
			return
		}
		raw, buffer, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer raw.Close()
		stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
		defer stop()
		if _, err = fmt.Fprintf(buffer, "HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: %s\r\n\r\n",
			controlhttpcommon.UpgradeHeaderValue); err != nil || buffer.Flush() != nil {
			return
		}
		secured, err := controlbase.Server(ctx, raw, c.controlKey, initial)
		if err != nil {
			return
		}
		defer secured.Close()
		(&http2.Server{}).ServeConn(secured, &http2.ServeConnOpts{
			Context: ctx, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				c.serveControl(secured.Peer(), w, r)
			}),
		})
	default:
		http.NotFound(w, r)
	}
}

func (c *tailscaleFixtureControl) serveControl(machine key.MachinePublic, w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.NotFound(w, r)
		return
	}
	body := http.MaxBytesReader(w, r.Body, 128<<10)
	switch r.URL.Path {
	case "/machine/register":
		var register tailcfg.RegisterRequest
		if json.NewDecoder(body).Decode(&register) != nil || register.Hostinfo == nil || register.Auth == nil {
			http.Error(w, "fixture registration requires credentials", http.StatusBadRequest)
			return
		}
		nodeID, address, auth := tailcfg.NodeID(1), tailscaleRunIP, "fixture-runtime-key"
		switch register.Hostinfo.Hostname {
		case "fixed-runtime":
		case "independent-peer":
			nodeID, address, auth = 2, tailscalePeerIP, "fixture-peer-key"
		default:
			http.Error(w, "unknown fixture host", http.StatusForbidden)
			return
		}
		if register.Auth.AuthKey != auth || register.NodeKey.IsZero() {
			c.denied.Add(1)
			http.Error(w, "wrong fixture identity", http.StatusForbidden)
			return
		}
		prefix := netip.MustParsePrefix(address + "/32")
		c.mu.Lock()
		c.nodes[machine] = tailcfg.Node{
			ID: nodeID, StableID: tailcfg.StableNodeID(register.Hostinfo.Hostname),
			Name: register.Hostinfo.Hostname + ".fixture.invalid.", User: 1,
			Machine: machine, Key: register.NodeKey, Addresses: []netip.Prefix{prefix}, AllowedIPs: []netip.Prefix{prefix},
			Hostinfo: register.Hostinfo.View(), Cap: register.Version, MachineAuthorized: true,
		}
		c.signalChange()
		c.mu.Unlock()
		_ = json.NewEncoder(w).Encode(tailcfg.RegisterResponse{
			User: tailcfg.User{ID: 1}, Login: tailcfg.Login{ID: 1, LoginName: "fixture@fixture.invalid"}, MachineAuthorized: true,
		})
	case "/machine/map":
		var request tailcfg.MapRequest
		if json.NewDecoder(body).Decode(&request) != nil {
			http.Error(w, "invalid map request", http.StatusBadRequest)
			return
		}
		c.mu.Lock()
		node, ok := c.nodes[machine]
		if !ok || node.Key != request.NodeKey {
			c.mu.Unlock()
			http.Error(w, "unknown fixture node", http.StatusForbidden)
			return
		}
		if !request.Stream {
			var local []netip.AddrPort
			for _, endpoint := range request.Endpoints {
				if endpoint.Addr().IsLoopback() {
					local = append(local, endpoint)
				}
			}
			if node.DiscoKey != request.DiscoKey || !slices.Equal(node.Endpoints, local) {
				node.DiscoKey, node.Endpoints = request.DiscoKey, local
				c.nodes[machine] = node
				c.signalChange()
			}
		}
		c.mu.Unlock()
		if !request.Stream && request.OmitPeers {
			return
		}
		c.sendMaps(r.Context(), w, machine, request)
	default:
		http.NotFound(w, r)
	}
}

func (c *tailscaleFixtureControl) signalChange() {
	close(c.changed)
	c.changed = make(chan struct{})
}

func (c *tailscaleFixtureControl) sendMaps(ctx context.Context, w http.ResponseWriter, machine key.MachinePublic, request tailcfg.MapRequest) {
	encoder, err := zstd.NewWriter(nil, zstd.WithEncoderConcurrency(1))
	if err != nil {
		return
	}
	defer encoder.Close()
	for {
		c.mu.Lock()
		own := c.nodes[machine]
		peers := make([]*tailcfg.Node, 0, len(c.nodes)-1)
		for identity, node := range c.nodes {
			if identity != machine {
				peers = append(peers, node.Clone())
			}
		}
		change := c.changed
		c.mu.Unlock()
		sort.Slice(peers, func(i, j int) bool { return peers[i].ID < peers[j].ID })
		message := tailcfg.MapResponse{
			Node: own.Clone(), Peers: peers, DERPMap: &tailcfg.DERPMap{Regions: map[int]*tailcfg.DERPRegion{}},
			Domain: "fixture.invalid", PacketFilter: tailcfg.FilterAllowAll,
			UserProfiles: []tailcfg.UserProfile{{ID: 1, LoginName: "fixture@fixture.invalid"}},
		}
		raw, err := json.Marshal(message)
		if err != nil {
			return
		}
		if request.Compress == "zstd" {
			raw = encoder.EncodeAll(raw, nil)
		}
		var size [4]byte
		binary.LittleEndian.PutUint32(size[:], uint32(len(raw)))
		if _, err := w.Write(size[:]); err != nil {
			return
		}
		if _, err := w.Write(raw); err != nil || !request.Stream {
			return
		}
		w.(http.Flusher).Flush()
		select {
		case <-ctx.Done():
			return
		case <-change:
		}
	}
}

func (c *tailscaleFixtureControl) summary() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var details []string
	for _, node := range c.nodes {
		details = append(details, fmt.Sprintf("%s endpoint count=%d", node.Name, len(node.Endpoints)))
	}
	return strings.Join(details, ", ")
}

func (c *tailscaleFixtureControl) assertStopped(t *testing.T) {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, node := range c.nodes {
		if node.ID != 1 {
			continue
		}
		for _, endpoint := range node.Endpoints {
			if endpoint.Addr().Is4() {
				socket, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(endpoint))
				if err != nil {
					t.Fatalf("stopped run still owns its physical WireGuard UDP socket: %v", err)
				}
				_ = socket.Close()
				return
			}
		}
	}
	t.Fatal("the controller did not observe a product WireGuard endpoint")
}
