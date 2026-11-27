//go:build with_gvisor

package vpntun_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/mobile/protection"
	"github.com/metacubex/mihomo/mobile/vpntun"
	"github.com/metacubex/mihomo/transport/shadowsocks/core"
	"github.com/metacubex/mihomo/transport/socks5"
	"github.com/miekg/dns"
	"golang.org/x/crypto/ssh"
	"golang.org/x/net/proxy"
)

func TestFixedOutboundRulesAndLocalProxyTransports(t *testing.T) {
	home := vpnTestHome(t)
	if home == "" {
		return
	}
	var gate protection.Gate
	if status := gate.InstallDialerHook(); status != protection.Success {
		t.Fatalf("install hook: %d", status)
	}
	publishTestNetwork(t, 1)
	engine := vpntun.NewEngine(&gate)
	mixed, reserveUDP := mixedPortFixture(t)
	if err := reserveUDP.Close(); err != nil {
		t.Fatal(err)
	}

	direct, directRequests := httpOutboundTarget(t)
	rejected, rejectedRequests := httpOutboundTarget(t)
	rematched, rematchedRequests := httpOutboundTarget(t)
	httpTarget, httpRequests := httpOutboundTarget(t)
	socksTarget, socksRequests := httpOutboundTarget(t)
	sshTarget, sshRequests := httpOutboundTarget(t)
	ssrTarget, ssrRequests := httpOutboundTarget(t)
	httpProxy, httpConnects := httpOutboundPeer(t, httpTarget.Listener.Addr().String())
	socksProxy, socksConnects := socksOutboundPeer(t, socksTarget.Listener.Addr().String())
	sshProxy, hostKey, sshConnects := sshOutboundPeer(t, sshTarget.Listener.Addr().String())
	ssrProxy, ssrConnects := ssrOutboundPeer(t, ssrTarget.Listener.Addr().String())
	resolver, dnsRequests := outboundDNSPeer(t)
	dnsDestination, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer dnsDestination.Close()
	dnsAddress := dnsDestination.Addr().(*net.TCPAddr)

	input := []byte(fmt.Sprintf(
		"mode: rule\nmixed-port: %d\n"+
			"proxies:\n"+
			"  - {name: chosen-direct, type: direct}\n"+
			"  - {name: chosen-reject, type: reject}\n"+
			"  - {name: chosen-rematch, type: rematch, target-sub-rule: after-rematch}\n"+
			"  - {name: chosen-http, type: http, server: 127.0.0.1, port: %d}\n"+
			"  - {name: chosen-socks, type: socks5, server: 127.0.0.1, port: %d}\n"+
			"  - {name: chosen-ssh, type: ssh, server: 127.0.0.1, port: %d, username: fixture, password: fixture-password, host-key: [%q]}\n"+
			"  - {name: chosen-ssr, type: ssr, server: 127.0.0.1, port: %d, cipher: aes-128-cfb, obfs: plain, protocol: origin, password: fixture-password}\n"+
			"  - {name: chosen-dns, type: dns}\n"+
			"dns:\n  enable: true\n  ipv6: false\n  enhanced-mode: redir-host\n"+
			"  nameserver: [%q]\n  default-nameserver: [%q]\n"+
			"sub-rules:\n  after-rematch: ['MATCH,DIRECT']\n"+
			"rules:\n"+
			"  - DST-PORT,%d,chosen-direct\n"+
			"  - DST-PORT,%d,chosen-reject\n"+
			"  - DST-PORT,%d,chosen-rematch\n"+
			"  - DST-PORT,%d,chosen-http\n"+
			"  - DST-PORT,%d,chosen-socks\n"+
			"  - DST-PORT,%d,chosen-ssh\n"+
			"  - DST-PORT,%d,chosen-ssr\n"+
			"  - DST-PORT,%d,chosen-dns\n"+
			"  - MATCH,REJECT\n",
		mixed.Port, httpProxy, socksProxy, sshProxy, hostKey, ssrProxy, "udp://"+resolver, "udp://"+resolver,
		listenerPort(direct.Listener), listenerPort(rejected.Listener), listenerPort(rematched.Listener),
		listenerPort(httpTarget.Listener), listenerPort(socksTarget.Listener), listenerPort(sshTarget.Listener),
		listenerPort(ssrTarget.Listener), dnsAddress.Port))
	if started := engine.StartProxy(1, input, vpntun.ProxyOptions{Home: home, NetworkGeneration: 1}); started.State != "running" {
		t.Fatalf("start: %+v", started)
	}
	defer engine.Stop(1)

	queryProxy(t, "http", mixed, direct.URL+"/direct", "received /direct")
	queryProxy(t, "http", mixed, rematched.URL+"/rematch", "received /rematch")
	queryProxy(t, "http", mixed, httpTarget.URL+"/http-tunnel", "received /http-tunnel")
	queryProxy(t, "http", mixed, socksTarget.URL+"/socks-tunnel", "received /socks-tunnel")
	queryProxy(t, "http", mixed, sshTarget.URL+"/ssh-tunnel", "received /ssh-tunnel")
	queryProxy(t, "http", mixed, ssrTarget.URL+"/ssr-tunnel", "received /ssr-tunnel")
	if directRequests.Load() != 1 || rematchedRequests.Load() != 1 || httpRequests.Load() != 1 ||
		socksRequests.Load() != 1 || sshRequests.Load() != 1 || ssrRequests.Load() != 1 ||
		httpConnects.Load() != 1 || socksConnects.Load() != 1 || sshConnects.Load() != 1 || ssrConnects.Load() != 1 {
		t.Fatal("target and upstream handshake counts did not identify the requested paths")
	}
	transport := &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: mixed.String()}), DisableKeepAlives: true}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 3 * time.Second}
	response, err := client.Get(rejected.URL + "/blocked")
	if response != nil {
		_ = response.Body.Close()
		if response.StatusCode == http.StatusOK {
			t.Fatal("reject returned the target's success")
		}
	}
	if rejectedRequests.Load() != 0 {
		t.Fatalf("reject reached the target: %v", err)
	}

	dialer, err := proxy.SOCKS5("tcp", mixed.String(), nil, &net.Dialer{Timeout: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := dialer.Dial("tcp", dnsAddress.String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	request := new(dns.Msg).SetQuestion("fixed-outbound.test.", dns.TypeA)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	reply, _, err := (&dns.Client{Net: "tcp"}).ExchangeWithConnContext(ctx, request, &dns.Conn{Conn: conn})
	if err != nil || len(reply.Answer) != 1 || dnsRequests.Load() != 1 {
		t.Fatalf("DNS outbound did not use the controlled resolver: %v, %v, requests %d", reply, err, dnsRequests.Load())
	}
	answer, ok := reply.Answer[0].(*dns.A)
	if !ok || !answer.A.Equal(net.IPv4(192, 0, 2, 4)) {
		t.Fatalf("unexpected resolver answer: %v", reply.Answer)
	}
}

func listenerPort(listener net.Listener) int { return listener.Addr().(*net.TCPAddr).Port }

func httpOutboundTarget(t *testing.T) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	requests := new(atomic.Int32)
	server := httptest.NewServer(http.HandlerFunc(func(output http.ResponseWriter, request *http.Request) {
		requests.Add(1)
		_, _ = fmt.Fprint(output, "received "+request.URL.Path)
	}))
	t.Cleanup(server.Close)
	return server, requests
}

func httpOutboundPeer(t *testing.T, target string) (int, *atomic.Int32) {
	t.Helper()
	connects := new(atomic.Int32)
	server := httptest.NewServer(http.HandlerFunc(func(output http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodConnect || request.Host != target {
			http.Error(output, "unexpected CONNECT destination", http.StatusBadRequest)
			return
		}
		client, buffer, err := output.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer client.Close()
		connects.Add(1)
		if _, err = buffer.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err == nil {
			if err = buffer.Flush(); err == nil {
				relayOutboundPeer(client, buffer.Reader, target)
			}
		}
	}))
	t.Cleanup(server.Close)
	return listenerPort(server.Listener), connects
}

func socksOutboundPeer(t *testing.T, target string) (int, *atomic.Int32) {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	connects := new(atomic.Int32)
	go func() {
		client, err := listener.Accept()
		if err != nil {
			return
		}
		defer client.Close()
		_ = client.SetDeadline(time.Now().Add(4 * time.Second))
		address, command, _, err := socks5.ServerHandshake(client, nil)
		if err != nil || command != socks5.CmdConnect || address.String() != target {
			return
		}
		connects.Add(1)
		relayOutboundPeer(client, client, target)
	}()
	return listenerPort(listener), connects
}

func ssrOutboundPeer(t *testing.T, target string) (int, *atomic.Int32) {
	t.Helper()
	cipher, err := core.PickCipher("aes-128-cfb", nil, "fixture-password")
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	connects := new(atomic.Int32)
	go func() {
		client, err := listener.Accept()
		if err != nil {
			return
		}
		defer client.Close()
		_ = client.SetDeadline(time.Now().Add(4 * time.Second))
		// The selected plain/origin SSR options put the target address first
		// on the encrypted stream.
		stream := cipher.StreamConn(client)
		address, err := socks5.ReadAddr0(stream)
		if err != nil || address.String() != target {
			return
		}
		connects.Add(1)
		relayOutboundPeer(stream, stream, target)
	}()
	return listenerPort(listener), connects
}

func sshOutboundPeer(t *testing.T, target string) (int, string, *atomic.Int32) {
	t.Helper()
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostKey, err := ssh.NewSignerFromKey(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	config := &ssh.ServerConfig{PasswordCallback: func(client ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
		if client.User() != "fixture" || string(password) != "fixture-password" {
			return nil, fmt.Errorf("invalid fixture credentials")
		}
		return nil, nil
	}}
	config.AddHostKey(hostKey)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	connects := new(atomic.Int32)
	go func() {
		client, err := listener.Accept()
		if err != nil {
			return
		}
		defer client.Close()
		_ = client.SetDeadline(time.Now().Add(4 * time.Second))
		connection, channels, requests, err := ssh.NewServerConn(client, config)
		if err != nil {
			return
		}
		defer connection.Close()
		go ssh.DiscardRequests(requests)
		for incoming := range channels {
			var destination struct {
				Host       string
				Port       uint32
				OriginHost string
				OriginPort uint32
			}
			if incoming.ChannelType() != "direct-tcpip" || ssh.Unmarshal(incoming.ExtraData(), &destination) != nil ||
				net.JoinHostPort(destination.Host, strconv.FormatUint(uint64(destination.Port), 10)) != target {
				_ = incoming.Reject(ssh.Prohibited, "unexpected fixture destination")
				continue
			}
			channel, requests, err := incoming.Accept()
			if err != nil {
				return
			}
			go ssh.DiscardRequests(requests)
			connects.Add(1)
			relayOutboundPeer(channel, channel, target)
			return
		}
	}()
	return listenerPort(listener), strings.TrimSpace(string(ssh.MarshalAuthorizedKey(hostKey.PublicKey()))), connects
}

func relayOutboundPeer(client io.ReadWriteCloser, input io.Reader, target string) {
	upstream, err := net.DialTimeout("tcp4", target, 3*time.Second)
	if err != nil {
		return
	}
	defer upstream.Close()
	deadline := time.Now().Add(4 * time.Second)
	if conn, ok := client.(net.Conn); ok {
		_ = conn.SetDeadline(deadline)
	}
	_ = upstream.SetDeadline(deadline)
	copied := make(chan struct{})
	go func() {
		_, _ = io.Copy(upstream, input)
		_ = upstream.(*net.TCPConn).CloseWrite()
		close(copied)
	}()
	_, _ = io.Copy(client, upstream)
	_ = client.Close()
	<-copied
}

func outboundDNSPeer(t *testing.T) (string, *atomic.Int32) {
	t.Helper()
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	requests := new(atomic.Int32)
	started := make(chan struct{})
	server := &dns.Server{PacketConn: socket, NotifyStartedFunc: func() { close(started) },
		Handler: dns.HandlerFunc(func(writer dns.ResponseWriter, request *dns.Msg) {
			reply := new(dns.Msg).SetReply(request)
			if len(request.Question) == 1 && request.Question[0].Name == "fixed-outbound.test." && request.Question[0].Qtype == dns.TypeA {
				requests.Add(1)
				reply.Answer = []dns.RR{&dns.A{
					Hdr: dns.RR_Header{Name: request.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
					A:   net.IPv4(192, 0, 2, 4),
				}}
			}
			_ = writer.WriteMsg(reply)
		})}
	go func() { _ = server.ActivateAndServe() }()
	t.Cleanup(func() { _ = server.Shutdown(); _ = socket.Close() })
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("controlled DNS resolver failed to start")
	}
	return socket.LocalAddr().String(), requests
}
