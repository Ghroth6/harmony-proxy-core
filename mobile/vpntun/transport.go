//go:build with_gvisor

// Package vpntun adapts a platform-owned TUN's packet I/O to Mihomo's gVisor stack.
package vpntun

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/metacubex/gvisor/pkg/buffer"
	"github.com/metacubex/gvisor/pkg/tcpip/header"
	"github.com/metacubex/gvisor/pkg/tcpip/link/channel"
	"github.com/metacubex/gvisor/pkg/tcpip/stack"
	"github.com/metacubex/mihomo/adapter/inbound"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/listener/sing"
	"github.com/metacubex/mihomo/listener/sing_tun"
	"github.com/metacubex/mihomo/log"
	tun "github.com/metacubex/sing-tun"
	M "github.com/metacubex/sing/common/metadata"
	N "github.com/metacubex/sing/common/network"
)

type Options struct {
	MTU               int      `json:"mtu"`
	Addresses         []string `json:"addresses"`
	DNSHijack         bool     `json:"dnsHijack"`
	Home              string   `json:"home"`
	NetworkGeneration uint64   `json:"networkGeneration"`
	ConfigurationID   string   `json:"configurationId,omitempty"`
}

// PacketDevice owns the duplicated descriptor and its wake resources. Read and
// write must react to context cancellation even if the best-effort Wake fails.
type PacketDevice interface {
	ReadPacket(context.Context, []byte) (int, error)
	WritePacket(context.Context, []byte) (int, error)
	Wake() error
	Close() error
}

type Transport struct {
	device  PacketDevice
	ctx     context.Context
	cancel  context.CancelCauseFunc
	stack   tun.Stack
	link    *channel.Endpoint
	router  *admittedTunnel
	handler *vpnPacketHandler
	ipv4    bool
	ipv6    bool
	workers sync.WaitGroup
	read    sync.Mutex
	write   sync.Mutex
	once    sync.Once
	result  error
}

var _ tun.GVisorTun = (*Transport)(nil)

type openFailure struct {
	cause, cleanup error
}

func (f *openFailure) Error() string { return errors.Join(f.cause, f.cleanup).Error() }
func (f *openFailure) Unwrap() error { return f.cause }

type vpnPacketHandler struct {
	*sing_tun.ListenerHandler
	mu          sync.Mutex
	icmpRoutes  []tun.DirectRouteDestination
	icmpClosing bool
}

func (h *vpnPacketHandler) PrepareConnection(network string, source M.Socksaddr, destination M.Socksaddr,
	routeContext tun.DirectRouteContext, timeout time.Duration) (tun.DirectRouteDestination, error) {
	route, err := h.ListenerHandler.PrepareConnection(network, source, destination, routeContext, timeout)
	if network != N.NetworkICMP {
		return route, err
	}
	if err != nil {
		// The stack treats an ordinary error with no route as permission to
		// synthesize a reply. Only the handler's deliberate on-link/fake-IP
		// decision may do that. An unavailable socket must drop the echo.
		return nil, errors.Join(tun.ErrDrop, err)
	}
	if route == nil {
		return nil, nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.icmpClosing {
		return nil, errors.Join(tun.ErrDrop, route.Close())
	}
	h.icmpRoutes = slices.DeleteFunc(h.icmpRoutes, func(active tun.DirectRouteDestination) bool { return active.IsClosed() })
	h.icmpRoutes = append(h.icmpRoutes, route)
	return route, nil
}

func (h *vpnPacketHandler) closeICMPRoutes() error {
	h.mu.Lock()
	h.icmpClosing = true
	routes := h.icmpRoutes
	h.icmpRoutes = nil
	h.mu.Unlock()
	var result error
	for _, route := range routes {
		if !route.IsClosed() {
			if err := route.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
				result = errors.Join(result, err)
			}
		}
	}
	return result
}

func parseOptions(options Options) (tun.Options, error) {
	result := tun.Options{MTU: uint32(options.MTU)}
	if options.MTU < 576 || options.MTU > 1500 || len(options.Addresses) == 0 {
		return result, errors.New("invalid VPN addresses or MTU")
	}
	for _, address := range options.Addresses {
		prefix, err := netip.ParsePrefix(address)
		if err != nil {
			return result, errors.New("invalid VPN address")
		}
		if prefix.Addr().Is4() {
			result.Inet4Address = append(result.Inet4Address, prefix)
		} else {
			if options.MTU < 1280 {
				return result, errors.New("VPN IPv6 requires an MTU of at least 1280")
			}
			result.Inet6Address = append(result.Inet6Address, prefix)
		}
	}
	return result, nil
}

// Open accepts ownership of device even on failure. The packet reader is
// enabled only after the actual upstream stack and handler start.
func Open(ctx context.Context, device PacketDevice, options Options, router C.Tunnel) (*Transport, error) {
	stackOptions, err := parseOptions(options)
	if err != nil {
		return nil, &openFailure{err, device.Close()}
	}
	if err := ctx.Err(); err != nil {
		return nil, &openFailure{err, device.Close()}
	}
	admitted := &admittedTunnel{Tunnel: router}
	handler, err := sing.NewListenerHandler(sing.ListenerConfig{
		Tunnel: admitted, Type: C.TUN, Additions: []inbound.Addition{inbound.WithInName("DEFAULT-TUN")},
	})
	if err != nil {
		return nil, &openFailure{err, device.Close()}
	}
	vpnHandler := &sing_tun.ListenerHandler{
		ListenerHandler: handler, Inet4Address: stackOptions.Inet4Address, Inet6Address: stackOptions.Inet6Address,
	}
	if options.DNSHijack {
		vpnHandler.DnsAddrPorts = []netip.AddrPort{netip.AddrPortFrom(netip.IPv4Unspecified(), 53)}
	}
	ctx, cancel := context.WithCancelCause(ctx)
	packetHandler := &vpnPacketHandler{ListenerHandler: vpnHandler}
	t := &Transport{device: device, ctx: ctx, cancel: cancel, link: channel.New(128, stackOptions.MTU, ""),
		router: admitted, handler: packetHandler, ipv4: len(stackOptions.Inet4Address) != 0, ipv6: len(stackOptions.Inet6Address) != 0}
	t.stack, err = tun.NewStack("gvisor", tun.StackOptions{
		Context: ctx, Tun: t, TunOptions: stackOptions, Handler: packetHandler, Logger: log.SingLogger,
		UDPTimeout: sing.UDPTimeout, ICMPTimeout: sing.ICMPTimeout,
	})
	if err != nil {
		return nil, &openFailure{err, t.Close()}
	}
	if err = t.stack.Start(); err != nil {
		return nil, &openFailure{err, t.Close()}
	}
	t.workers.Add(2)
	go t.readPackets(options.MTU)
	go t.writePackets()
	return t, nil
}

func (t *Transport) readPackets(mtu int) {
	defer t.workers.Done()
	packet := make([]byte, mtu+1)
	for t.ctx.Err() == nil {
		n, err := t.Read(packet)
		if err != nil {
			if t.ctx.Err() == nil {
				t.cancel(fmt.Errorf("read VPN packet: %w", err))
			}
			return
		}
		if n == 0 || n > mtu {
			t.cancel(errors.New("VPN packet length outside the configured MTU"))
			return
		}
		switch packet[0] >> 4 {
		case 4:
			if t.ipv4 {
				t.inject(packet[:n], false)
			}
		case 6:
			if t.ipv6 {
				t.inject(packet[:n], true)
			}
		}
	}
}

func (t *Transport) inject(bytes []byte, ipv6 bool) {
	protocol := header.IPv4ProtocolNumber
	if ipv6 {
		protocol = header.IPv6ProtocolNumber
	}
	packet := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(append([]byte(nil), bytes...))})
	t.link.InjectInbound(protocol, packet)
	packet.DecRef()
}

func (t *Transport) writePackets() {
	defer t.workers.Done()
	for {
		packet := t.link.ReadContext(t.ctx)
		if packet == nil {
			return
		}
		_, err := t.WritePacket(packet)
		packet.DecRef()
		if err != nil {
			return
		}
	}
}

func (t *Transport) NewEndpoint() (stack.LinkEndpoint, stack.NICOptions, error) {
	return t.link, stack.NICOptions{}, nil
}

func (t *Transport) Read(packet []byte) (int, error) {
	t.read.Lock()
	defer t.read.Unlock()
	if err := t.ctx.Err(); err != nil {
		return 0, err
	}
	return t.device.ReadPacket(t.ctx, packet)
}

func (t *Transport) Write(packet []byte) (int, error) {
	t.write.Lock()
	defer t.write.Unlock()
	if err := t.ctx.Err(); err != nil {
		return 0, err
	}
	n, err := t.device.WritePacket(t.ctx, packet)
	if err == nil && n != len(packet) {
		err = io.ErrShortWrite
	}
	if err != nil && t.ctx.Err() == nil {
		t.cancel(fmt.Errorf("write VPN packet: %w", err))
	}
	return n, err
}

func (t *Transport) WritePacket(packet *stack.PacketBuffer) (int, error) {
	bytes := make([]byte, 0, packet.Size())
	for _, segment := range packet.AsSlices() {
		bytes = append(bytes, segment...)
	}
	return t.Write(bytes)
}

func (t *Transport) Err() error { return context.Cause(t.ctx) }

func (t *Transport) Close() error {
	t.once.Do(func() {
		t.cancel(context.Canceled)
		t.router.seal()
		// Poll also checks cancellation periodically if the wake write fails.
		_ = t.device.Wake()
		t.workers.Wait()
		icmpErr := t.handler.closeICMPRoutes()
		var stackErr error
		if t.stack != nil {
			stackErr = t.stack.Close()
		}
		t.router.active.Wait()
		t.link.Close()
		// Direct stack callbacks can also call the device outside the pumps.
		// Drain any access that entered before cancellation.
		t.read.Lock()
		t.write.Lock()
		t.result = errors.Join(icmpErr, stackErr, t.device.Close())
		t.write.Unlock()
		t.read.Unlock()
	})
	return t.result
}
