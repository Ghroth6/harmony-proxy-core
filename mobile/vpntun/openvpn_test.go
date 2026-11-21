//go:build with_gvisor

package vpntun_test

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/mobile/protection"
	"github.com/metacubex/mihomo/mobile/vpntun"
	ovpn "github.com/metacubex/mihomo/transport/openvpn"
	"github.com/metacubex/mipstack"
	"github.com/metacubex/tls"
)

func TestFixedOpenVPNUsesItsIndependentPeerKeyExchange(t *testing.T) {
	home := vpnTestHome(t)
	if home == "" {
		return
	}
	var gate protection.Gate
	if code := gate.InstallDialerHook(); code != protection.Success {
		t.Fatalf("install fixed socket hook: %d", code)
	}
	publishTestNetwork(t, 1)
	ca, key := protocolTestCertificate(t)
	certificate, err := tls.X509KeyPair([]byte(ca), []byte(key))
	if err != nil {
		t.Fatal(err)
	}
	prefix := netip.MustParsePrefix("198.18.119.2/24")
	stack, err := mipstack.New(mipstack.Config{LocalAddresses: []netip.Prefix{prefix}, MTU: 1500})
	if err != nil {
		t.Fatal(err)
	}
	defer stack.Close()
	if err = stack.Start(); err != nil {
		t.Fatal(err)
	}
	target, err := stack.ListenTCP(context.Background(), "tcp4", netip.AddrPortFrom(prefix.Addr(), 0))
	if err != nil {
		t.Fatal(err)
	}
	var requests atomic.Int32
	origin := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		_, _ = fmt.Fprint(w, "inside OpenVPN "+r.URL.Path)
	})}
	defer origin.Close()
	go func() { _ = origin.Serve(target) }()
	udpTarget, err := stack.ListenUDP(context.Background(), "udp4", netip.AddrPortFrom(prefix.Addr(), 0))
	if err != nil {
		t.Fatal(err)
	}
	defer udpTarget.Close()
	var datagrams atomic.Int32
	go func() {
		payload := make([]byte, 128)
		count, source, err := udpTarget.ReadFrom(payload)
		if err == nil {
			datagrams.Add(1)
			_, _ = udpTarget.WriteTo(append([]byte("echo "), payload[:count]...), source)
		}
	}()
	peer, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	peerExit := make(chan error, 1)
	go func() {
		conn, err := peer.AcceptTCP()
		if err == nil {
			err = serveOpenVPNFixture(conn, certificate, stack)
		}
		peerExit <- err
	}()
	entry, reservation := mixedPortFixture(t)
	if err = reservation.Close(); err != nil {
		t.Fatal(err)
	}
	input := []byte(fmt.Sprintf("mixed-port: %d\nproxies:\n"+
		"  - {name: actual-ovpn, type: openvpn, server: 127.0.0.1, port: %d, proto: tcp, ca: %q, "+
		"cipher: AES-128-GCM, auth: SHA256, username: fixture, password: fixture, handshake-timeout: 3, udp: true}\n"+
		"rules: ['MATCH,actual-ovpn']\n", entry.Port, listenerPort(peer), ca))
	engine := vpntun.NewEngine(&gate)
	defer engine.Stop(1)
	if started := engine.StartProxy(1, input, vpntun.ProxyOptions{Home: home, NetworkGeneration: 1}); started.State != "running" {
		t.Fatalf("ordinary OpenVPN entry: %+v", started)
	}
	t.Cleanup(func() {
		select {
		case err := <-peerExit:
			if t.Failed() {
				t.Logf("independent OpenVPN peer: %v", err)
			}
		default:
		}
	})
	queryProxy(t, "http", entry, "http://"+target.Addr().String()+"/peer", "inside OpenVPN /peer")
	queryProtocolUDP(t, entry, udpTarget.LocalAddr().String())
	if requests.Load() != 1 || datagrams.Load() != 1 {
		t.Fatalf("the private IP endpoints did not see both requests: %d %d", requests.Load(), datagrams.Load())
	}
	if stopped := engine.Stop(1); stopped.State != "stopped" {
		t.Fatalf("ordinary OpenVPN did not stop: %+v", stopped)
	}
	assertPortReusable(t, entry)
	select {
	case <-peerExit:
	case <-time.After(2 * time.Second):
		t.Fatal("stopped outbound still held its independent OpenVPN socket")
	}
}

type openVPNFixtureLink struct{ ovpn.PacketIO }

func (c openVPNFixtureLink) ReadPacket(context.Context) ([]byte, error) {
	return c.PacketIO.ReadPacket()
}
func (c openVPNFixtureLink) WritePacket(_ context.Context, data []byte) error {
	return c.PacketIO.WritePacket(data)
}
func (c openVPNFixtureLink) WritePacketAllowActiveStop(ctx context.Context, data []byte) error {
	return c.WritePacket(ctx, data)
}

func serveOpenVPNFixture(conn *net.TCPConn, certificate tls.Certificate, stack *mipstack.Stack) error {
	defer conn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	link := openVPNFixtureLink{ovpn.NewTCPPacketIO(conn)}
	packet, err := link.PacketIO.ReadPacket()
	if err != nil {
		return err
	}
	reset, _, _, err := ovpn.DecodeControlPacket(nil, packet)
	if err != nil || reset.Opcode != ovpn.PControlHardResetClientV2 {
		return fmt.Errorf("initial OpenVPN reset: %v", err)
	}
	var session ovpn.SessionID
	copy(session[:], "peer0001")
	control := ovpn.NewControlChannel(link, nil, session)
	control.SetRemoteSessionID(reset.LocalSession)
	control.MarkReceived(reset.MessageID)
	control.QueueAck(reset.MessageID)
	if _, err = control.Send(ctx, ovpn.PControlHardResetServerV2, nil); err != nil {
		return err
	}
	secure := tls.Server(ovpn.NewControlConn(control), &tls.Config{Certificates: []tls.Certificate{certificate}})
	if err = secure.HandshakeContext(ctx); err != nil {
		return fmt.Errorf("OpenVPN TLS: %w", err)
	}
	wire := bufio.NewReader(secure)
	keys, err := openVPNFixtureKeys(wire, secure, reset.LocalSession, session)
	if err != nil {
		return err
	}
	request, err := wire.ReadString(0)
	if err != nil || request != "PUSH_REQUEST\x00" {
		return fmt.Errorf("unexpected OpenVPN push request: %q (%v)", request, err)
	}
	if _, err = io.WriteString(secure, "PUSH_REPLY,topology subnet,ifconfig 198.18.119.10 255.255.255.0,cipher AES-128-GCM\x00"); err != nil {
		return err
	}
	channel, err := ovpn.NewDataChannel(keys, ovpn.CipherAES128GCM, ovpn.AuthSHA256, 0, 0)
	if err != nil {
		return err
	}
	go func() {
		buffer := make([]byte, 2048)
		for {
			length := []int{0}
			_, err := stack.Read([][]byte{buffer}, length, 0)
			if err != nil {
				return
			}
			wirePacket, err := channel.Encrypt(buffer[:length[0]])
			if err != nil || link.PacketIO.WritePacket(wirePacket) != nil {
				return
			}
		}
	}()
	for {
		packet, err = link.PacketIO.ReadPacket()
		if err != nil {
			return err
		}
		if len(packet) == 0 {
			continue
		}
		opcode := ovpn.Opcode(packet[0] >> 3)
		if opcode != ovpn.PDataV1 && opcode != ovpn.PDataV2 {
			continue
		}
		plaintext, err := channel.Decrypt(packet)
		if err != nil {
			return err
		}
		if !ovpn.IsPingPacket(plaintext) {
			if _, err := stack.Write([][]byte{plaintext}, 0); err != nil {
				return err
			}
		}
	}
}

func openVPNFixtureKeys(reader io.Reader, writer io.Writer, client, server ovpn.SessionID) (*ovpn.KeyMaterial, error) {
	var sources ovpn.KeySource2
	var header [5]byte
	for _, data := range [][]byte{header[:], sources.Client.PreMaster[:], sources.Client.Random1[:], sources.Client.Random2[:]} {
		if _, err := io.ReadFull(reader, data); err != nil {
			return nil, err
		}
	}
	if binary.BigEndian.Uint32(header[:4]) != 0 || header[4]&0x0f != ovpn.KeyMethod2 {
		return nil, fmt.Errorf("invalid OpenVPN key method")
	}
	for field := 0; field < 4; field++ {
		var length uint16
		if err := binary.Read(reader, binary.BigEndian, &length); err != nil {
			return nil, err
		}
		if _, err := io.CopyN(io.Discard, reader, int64(length)); err != nil {
			return nil, err
		}
	}
	if _, err := rand.Read(sources.Server.Random1[:]); err != nil {
		return nil, err
	}
	if _, err := rand.Read(sources.Server.Random2[:]); err != nil {
		return nil, err
	}
	method := []byte{0, 0, 0, 0, ovpn.KeyMethod2}
	method = append(method, sources.Server.Random1[:]...)
	method = append(method, sources.Server.Random2[:]...)
	method = append(method, 0, 1, 0, 0, 1, 0, 0, 1, 0, 0, 1, 0)
	if _, err := writer.Write(method); err != nil {
		return nil, err
	}
	derived, err := ovpn.DeriveClientKeyMaterial(sources, client, server, 32)
	if err != nil {
		return nil, err
	}
	return &ovpn.KeyMaterial{
		SendCipherKey: derived.RecvCipherKey[:16], SendHMACKey: derived.RecvHMACKey,
		RecvCipherKey: derived.SendCipherKey[:16], RecvHMACKey: derived.SendHMACKey,
	}, nil
}
