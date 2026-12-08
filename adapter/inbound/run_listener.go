package inbound

import (
	"context"
	"net"

	C "github.com/metacubex/mihomo/constant"
)

type runListenerConfig struct {
	C.InboundListenConfig
	owner interface {
		BindListener(net.Listener) net.Listener
	}
}

// ForTunnel associates accepted TCP sockets with their embedded run before
// the listener's protocol handshake can read a byte. UDP keeps its native type.
func ForTunnel(lc C.InboundListenConfig, ingress C.Tunnel) C.InboundListenConfig {
	owner, ok := ingress.(interface {
		BindListener(net.Listener) net.Listener
	})
	if !ok {
		return lc
	}
	return runListenerConfig{lc, owner}
}

func (c runListenerConfig) Listen(ctx context.Context, network, address string) (net.Listener, error) {
	l, err := c.InboundListenConfig.Listen(ctx, network, address)
	if err != nil {
		return nil, err
	}
	return c.owner.BindListener(l), nil
}
