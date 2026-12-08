package inbound

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"

	"github.com/metacubex/mihomo/adapter/inbound"
	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"
)

type Base struct {
	config       *BaseOption
	name         string
	specialRules string
	listenAddr   netip.Addr
	ports        utils.IntRanges[uint16]
	bindMu       sync.Mutex
	bound        []io.Closer
	bindTunnel   C.Tunnel
}

func NewBase(options *BaseOption) (*Base, error) {
	if options.Listen == "" {
		options.Listen = "0.0.0.0"
	}
	addr, err := netip.ParseAddr(options.Listen)
	if err != nil {
		return nil, err
	}
	ports, err := utils.NewUnsignedRanges[uint16](options.Port)
	if err != nil {
		return nil, err
	}
	return &Base{
		name:         options.Name(),
		listenAddr:   addr,
		specialRules: options.SpecialRules,
		ports:        ports,
		config:       options,
	}, nil
}

// Config implements constant.InboundListener
func (b *Base) Config() C.InboundConfig {
	return b.config
}

// Address implements constant.InboundListener
func (b *Base) Address() string {
	return b.RawAddress()
}

// Close implements constant.InboundListener
func (*Base) Close() error {
	return nil
}

// Name implements constant.InboundListener
func (b *Base) Name() string {
	return b.name
}

// RawAddress implements constant.InboundListener
func (b *Base) RawAddress() string {
	if len(b.ports) == 0 {
		return net.JoinHostPort(b.listenAddr.String(), "0")
	}
	address := make([]string, 0, len(b.ports))
	b.ports.Range(func(port uint16) bool {
		address = append(address, net.JoinHostPort(b.listenAddr.String(), strconv.Itoa(int(port))))
		return true
	})
	return strings.Join(address, ",")
}

// Listen implements constant.InboundListener
func (*Base) Listen(tunnel C.Tunnel) error {
	return nil
}

func (b *Base) Additions() []inbound.Addition {
	return b.config.Additions()
}

func (b *Base) ListenConfig() C.InboundListenConfig {
	return &observedListenConfig{InboundListenConfig: b.config.ListenConfig(), owner: b}
}

// TrackBindings observes successful socket acquisitions during one Listen call.
// TCP accepts belong to the embedded run; packet sockets keep their native type.
func (b *Base) TrackBindings(tunnel C.Tunnel) func() []io.Closer {
	b.bindMu.Lock()
	b.bindTunnel = tunnel
	b.bound = make([]io.Closer, 0)
	b.bindMu.Unlock()
	return func() []io.Closer {
		b.bindMu.Lock()
		defer b.bindMu.Unlock()
		sockets := b.bound
		b.bound = nil
		return sockets
	}
}

type observedListenConfig struct {
	C.InboundListenConfig
	owner *Base
}

func (c *observedListenConfig) Listen(ctx context.Context, network, address string) (net.Listener, error) {
	c.owner.bindMu.Lock()
	config := inbound.ForTunnel(c.InboundListenConfig, c.owner.bindTunnel)
	c.owner.bindMu.Unlock()
	socket, err := config.Listen(ctx, network, address)
	if err == nil {
		c.record(socket)
	}
	return socket, err
}

func (c *observedListenConfig) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	socket, err := c.InboundListenConfig.ListenPacket(ctx, network, address)
	if err == nil {
		c.record(socket)
	}
	return socket, err
}

func (c *observedListenConfig) record(socket io.Closer) {
	c.owner.bindMu.Lock()
	defer c.owner.bindMu.Unlock()
	if c.owner.bound != nil {
		c.owner.bound = append(c.owner.bound, socket)
	}
}

var _ C.InboundListener = (*Base)(nil)

type BaseOption struct {
	NameStr      string `inbound:"name"`
	Listen       string `inbound:"listen,omitempty"`
	Port         string `inbound:"port,omitempty"`
	SpecialRules string `inbound:"rule,omitempty"`
	SpecialProxy string `inbound:"proxy,omitempty"`
	RoutingMark  int    `inbound:"routing-mark,omitempty"`

	//
	// The following parameters are used internally, assign value by the structure decoder are disallowed
	//
	ListenConfigForAPI C.InboundListenConfig `inbound:"-"`
}

func (o BaseOption) Name() string {
	return o.NameStr
}

func (o BaseOption) Equal(config C.InboundConfig) bool {
	return optionToString(o) == optionToString(config)
}

func (o BaseOption) Additions() []inbound.Addition {
	return []inbound.Addition{
		inbound.WithInName(o.NameStr),
		inbound.WithSpecialRules(o.SpecialRules),
		inbound.WithSpecialProxy(o.SpecialProxy),
	}
}

func (o BaseOption) ListenConfig() C.InboundListenConfig {
	if o.ListenConfigForAPI != nil {
		return o.ListenConfigForAPI
	}
	lc := inbound.NewListenConfig()
	lc.SetRouteMark(o.RoutingMark)
	return lc
}

var _ C.InboundConfig = (*BaseOption)(nil)

func optionToString(option any) string {
	str, _ := json.Marshal(option)
	return string(str)
}
