package dns

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"
	D "github.com/miekg/dns"
)

type reservedDNSPorts struct {
	C.InboundListenConfig
	tcp net.Listener
	udp net.PacketConn
}

func (p reservedDNSPorts) Listen(context.Context, string, string) (net.Listener, error) {
	return p.tcp, nil
}
func (p reservedDNSPorts) ListenPacket(context.Context, string, string) (net.PacketConn, error) {
	return p.udp, nil
}

type heldDNSHandler struct {
	entered, cancelled, release chan struct{}
}

func (h *heldDNSHandler) ServeMsg(ctx context.Context, _ *D.Msg) (*D.Msg, error) {
	close(h.entered)
	<-ctx.Done()
	close(h.cancelled)
	<-h.release
	return nil, ctx.Err()
}

func TestMobileDNSReleasesBothPortsBeforeSlowHandlerRetires(t *testing.T) {
	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	addr := tcp.Addr().String()
	udp, err := net.ListenPacket("udp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()

	h := &heldDNSHandler{make(chan struct{}), make(chan struct{}), make(chan struct{})}
	var unblock sync.Once
	release := func() { unblock.Do(func() { close(h.release) }) }
	defer func() { release(); _ = CloseMobileServer() }()
	if err := ReCreateCheckedServer(addr, reservedDNSPorts{tcp: tcp, udp: udp}, h); err != nil {
		t.Fatal(err)
	}
	client, err := net.Dial("udp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	wire, err := new(D.Msg).SetQuestion("retire.invalid.", D.TypeA).Pack()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = client.Write(wire); err != nil {
		t.Fatal(err)
	}
	awaitWorker(t, h.entered)
	stopped := make(chan error, 1)
	go func() { stopped <- CloseMobileServer() }()
	awaitWorker(t, h.cancelled)

	deadline := time.Now().Add(time.Second)
	for {
		rebound, err := net.Listen("tcp4", addr)
		if err == nil {
			_ = rebound.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("TCP port remains occupied: %v", err)
		}
		time.Sleep(5 * time.Millisecond)
	}
	for {
		rebound, err := net.ListenPacket("udp4", addr)
		if err == nil {
			_ = rebound.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("UDP port remains occupied: %v", err)
		}
		time.Sleep(5 * time.Millisecond)
	}
	select {
	case err := <-stopped:
		t.Fatalf("cleanup ended before handler retired: %v", err)
	case <-time.After(2100 * time.Millisecond):
	}
	release()
	select {
	case err := <-stopped:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("cleanup did not finish after handler retired")
	}
}
