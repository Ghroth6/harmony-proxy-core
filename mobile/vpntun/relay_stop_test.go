//go:build with_gvisor

package vpntun_test

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/mobile/protection"
	"github.com/metacubex/mihomo/mobile/vpntun"
	"github.com/metacubex/mihomo/tunnel"
	"github.com/metacubex/mipstack"
)

type halfClosePeer struct {
	net.Conn
	writeClosed chan struct{}
	once        sync.Once
}

func (p *halfClosePeer) CloseWrite() error {
	p.once.Do(func() { close(p.writeClosed) })
	return nil
}

type relayStopProxy struct {
	C.Proxy
	peer net.Conn
}

func (p relayStopProxy) DialContext(context.Context, *C.Metadata) (C.Conn, error) {
	return outbound.NewConn(p.peer, p.Adapter()), nil
}

func TestEngineStopInterruptsOpenAndHalfClosedTCP(t *testing.T) {
	home := vpnTestHome(t)
	if home == "" {
		return
	}
	publishTestNetwork(t, 1)
	for _, clientFin := range []bool{false, true} {
		t.Run(fmt.Sprintf("clientFin_%v", clientFin), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			clientStack, err := mipstack.New(mipstack.Config{
				LocalAddresses: []netip.Prefix{netip.MustParsePrefix("198.18.0.2/24")}, MTU: 1500,
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := clientStack.Start(); err != nil {
				t.Fatal(err)
			}
			defer clientStack.Close()

			socket, peer := net.Pipe()
			defer peer.Close()
			wrappedPeer := &halfClosePeer{Conn: socket, writeClosed: make(chan struct{})}
			device := &packetDevice{input: make(chan []byte, 20), output: make(chan []byte, 20)}
			gate := &protection.Gate{}
			if gate.Register(1, func(uint64, uint64, uintptr) int32 { return protection.Failed }) != protection.Success {
				t.Fatal("protection fixture")
			}
			engine := vpntun.NewEngine(gate)
			if s := engine.Start(1, device, []byte("mode: rule\nrules: ['MATCH,DIRECT']\n"), vpntun.Options{MTU: 1500, Addresses: []string{"198.18.0.1/24"}, Home: home, NetworkGeneration: 1}); s.State != "running" {
				t.Fatal(s)
			}
			defer engine.Stop(1)
			proxy := relayStopProxy{adapter.NewProxy(outbound.NewReject()), wrappedPeer}
			tunnel.UpdateProxies(map[string]C.Proxy{"DIRECT": proxy}, nil)
			go func() {
				buf := make([]byte, 1500)
				sizes := make([]int, 1)
				for {
					if _, err := clientStack.Read([][]byte{buf}, sizes, 0); err != nil {
						return
					}
					select {
					case device.input <- append([]byte(nil), buf[:sizes[0]]...):
					case <-ctx.Done():
						return
					}
				}
			}()
			go func() {
				for {
					select {
					case pkt := <-device.output:
						if _, err := clientStack.Write([][]byte{pkt}, 0); err != nil {
							return
						}
					case <-ctx.Done():
						return
					}
				}
			}()

			client, err := clientStack.DialTCP(ctx, "tcp4", netip.AddrPort{}, netip.MustParseAddrPort("198.18.0.3:43201"))
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			_ = client.SetDeadline(time.Now().Add(time.Second))
			_ = peer.SetDeadline(time.Now().Add(time.Second))
			if _, err := client.Write([]byte("x")); err != nil {
				t.Fatal(err)
			}
			data := make([]byte, 1)
			if _, err := io.ReadFull(peer, data); err != nil || string(data) != "x" {
				t.Fatalf("flow never reached outbound: %q %v", data, err)
			}
			_ = peer.SetDeadline(time.Time{})
			if clientFin {
				if err := client.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
					t.Fatal(err)
				}
				select {
				case <-wrappedPeer.writeClosed:
				case <-ctx.Done():
					t.Fatal("client FIN did not reach outbound")
				}
			}

			result := make(chan vpntun.Snapshot, 1)
			go func() { result <- engine.Stop(1) }()
			select {
			case s := <-result:
				if s.State != "stopped" || s.Code != "" || device.closed.Load() != 1 {
					t.Fatal(s, device.closed.Load())
				}
			case <-time.After(time.Second):
				_ = peer.Close()
				<-result
				t.Fatal("Stop depended on the upstream peer")
			}
		})
	}
}
