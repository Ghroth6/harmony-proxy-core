//go:build with_gvisor

package vpntun

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/component/platformnetwork"
	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/mobile/network"
	"github.com/metacubex/mihomo/mobile/protection"
	"github.com/metacubex/mihomo/tunnel"
	"github.com/metacubex/mihomo/tunnel/statistic"
)

// Fixtures are local Go interfaces. Neither the packet device nor the resolver
// nor the proxy can perform host network I/O.
type stopDevice struct{ wake chan struct{} }

func (*stopDevice) ReadPacket(ctx context.Context, _ []byte) (int, error) {
	<-ctx.Done()
	return 0, ctx.Err()
}
func (*stopDevice) WritePacket(ctx context.Context, p []byte) (int, error) { return len(p), nil }
func (d *stopDevice) Wake() error                                          { close(d.wake); return nil }
func (*stopDevice) Close() error                                           { return nil }

type operationGate struct {
	entered chan context.Context
	release chan struct{}
	ended   chan error
}

func (g *operationGate) wait(ctx context.Context) {
	g.entered <- ctx
	select {
	case <-g.release:
	case <-ctx.Done():
	}
	g.ended <- ctx.Err()
}

type waitingResolver struct {
	resolver.Resolver
	gate *operationGate
}

func (waitingResolver) Invalid() bool { return true }
func (r waitingResolver) LookupIPv4(ctx context.Context, _ string) ([]netip.Addr, error) {
	r.gate.wait(ctx)
	return nil, resolver.ErrIPNotFound
}

type waitingProxy struct {
	C.Proxy
	gate *operationGate
}

func (p waitingProxy) DialContext(ctx context.Context, _ *C.Metadata) (C.Conn, error) {
	if p.gate != nil {
		p.gate.wait(ctx)
	}
	// Terminate retry so the phase under observation accounts for the wait.
	return nil, resolver.ErrIPNotFound
}

func receiveStopEvent[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(8 * time.Second):
		t.Fatal("fixture failed to reach the expected phase")
	}
	var zero T
	return zero
}

// Start the normal engine in a temporary home. The network snapshot exists
// only in this test process. No listeners, actual VPN, or upstream are opened.
func startStopFixture(t *testing.T, device PacketDevice, config string, callbacks ...protection.Callback) *Engine {
	t.Helper()
	last, _ := platformnetwork.Generation()
	generation := last + 1
	if r := network.Submit("stop-test", FixtureNetworkBytes(generation)); r.Category != "published" {
		t.Fatal(r)
	}
	gate := &protection.Gate{}
	callback := protection.Callback(func(uint64, uint64, uintptr) int32 { return protection.Failed })
	if len(callbacks) != 0 {
		callback = callbacks[0]
	}
	if device != nil && gate.Register(1, callback) != protection.Success {
		t.Fatal("register fixture")
	}
	engine := NewEngine(gate)
	options := Options{MTU: 1500, Addresses: []string{"192.0.2.1/24"}, Home: t.TempDir(), NetworkGeneration: generation}
	var s Snapshot
	if device != nil {
		s = engine.Start(1, device, []byte(config), options)
	} else {
		s = engine.StartProxy(1, []byte(config), ProxyOptions{Home: options.Home, NetworkGeneration: generation})
	}
	if s.State != "running" {
		t.Fatal(s)
	}
	return engine
}

func TestStopCancelsUntrackedTCP(t *testing.T) {
	if FixtureHome(t) == "" {
		return
	}
	for _, phase := range []string{"resolve", "dial"} {
		t.Run(phase, func(t *testing.T) {
			gate := &operationGate{make(chan context.Context, 1), make(chan struct{}), make(chan error, 1)}
			proxy := waitingProxy{Proxy: adapter.NewProxy(outbound.NewReject())}
			rules := "  - MATCH,DIRECT\n"
			if phase == "resolve" {
				rules = "  - IP-CIDR,192.0.2.0/24,DIRECT\n" + rules
			}
			engine := startStopFixture(t, &stopDevice{make(chan struct{})}, "mode: rule\nrules:\n"+rules)
			if phase == "resolve" {
				resolver.DefaultResolver = waitingResolver{gate: gate}
				resolver.DisableIPv6 = true
			} else {
				proxy.gate = gate
			}
			tunnel.UpdateProxies(map[string]C.Proxy{"DIRECT": proxy}, nil)
			inbound, peer := net.Pipe()
			defer peer.Close()
			go engine.transport.router.HandleTCPConn(inbound, &C.Metadata{NetWork: C.TCP, Type: C.TUN, Host: "probe.invalid", DstPort: 443})
			receiveStopEvent(t, gate.entered)
			statistic.DefaultManager.Range(func(statistic.Tracker) bool { t.Error("unexpected tracker before dial completed"); return false })
			done := make(chan Snapshot, 1)
			go func() { done <- engine.Stop(1) }()
			select {
			case cause := <-gate.ended:
				if !errors.Is(cause, context.Canceled) {
					t.Errorf("stop cancellation = %v", cause)
				}
			case <-time.After(time.Second):
				t.Error("operation did not observe Stop")
				close(gate.release)
			}
			if s := receiveStopEvent(t, done); s.State != "stopped" || s.Code != "" {
				t.Fatal(s)
			}
		})
	}
}

func TestStopRechecksBusyProtection(t *testing.T) {
	if FixtureHome(t) == "" {
		return
	}
	entered, release := make(chan struct{}), make(chan struct{})
	callback := func(uint64, uint64, uintptr) int32 {
		close(entered)
		<-release
		return protection.Success
	}
	engine := startStopFixture(t, &stopDevice{make(chan struct{})}, "rules: ['MATCH,DIRECT']", callback)
	finished := make(chan int32, 1)
	go func() { finished <- engine.protected.Probe(1, 20) }()
	receiveStopEvent(t, entered)
	got := engine.Stop(1)
	if got.State != "cleanup-failed" || got.Code != "VPN_PROTECTION_RELEASE_PENDING" {
		t.Error(got)
	}
	if got := engine.StartProxy(2, nil, ProxyOptions{}); got.Code != "VPN_RUN_BUSY" {
		t.Error(got)
	}
	close(release)
	receiveStopEvent(t, finished)
	if got := engine.Stop(1); got.State != "stopped" || got.Code != "" {
		t.Fatal(got)
	}
}
