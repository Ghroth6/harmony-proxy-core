package dns

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"

	D "github.com/miekg/dns"
)

type client struct {
	port   string
	host   string
	dialer *dnsDialer
	schema string
}

var _ dnsClient = (*client)(nil)

// Address implements dnsClient
func (c *client) Address() string {
	return fmt.Sprintf("%s://%s", c.schema, net.JoinHostPort(c.host, c.port))
}

func (c *client) ExchangeContext(ctx context.Context, m *D.Msg) (*D.Msg, error) {
	addr := net.JoinHostPort(c.host, c.port)
	exchange := func(network string) (*D.Msg, error) {
		conn, err := dialExchangeConn(ctx, c.dialer, network, addr)
		if err != nil {
			return nil, err
		}
		defer conn.Close()
		return exchangeOnConn(ctx, conn, m)
	}
	msg, err := exchange(c.schema)
	if c.schema == "udp" && msg != nil && msg.Truncated {
		log.Debugln("[DNS] Truncated reply from %s:%s for %s over UDP, retrying over TCP", c.host, c.port, m.Question[0].String())
		return exchange("tcp")
	}
	return msg, err
}

func dialExchangeConn(ctx context.Context, d *dnsDialer, network, addr string) (net.Conn, error) {
	conn, err := d.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	if run, ok := ctx.Value(resolverRunKey{}).(C.RunWork); ok {
		return run.OwnConn(conn)
	}
	return conn, nil
}

// miekg/dns uses I/O deadlines. Close this particular socket on cancellation
// and join the interruption before returning or putting a TLS stream back.
func exchangeOnConn(ctx context.Context, conn net.Conn, m *D.Msg) (reply *D.Msg, err error) {
	if ctx.Done() != nil {
		done := N.SetupContextForConn(ctx, conn)
		defer done(&err)
	}
	client := &D.Client{UDPSize: 4096, Timeout: 5 * time.Second}
	reply, _, err = client.ExchangeWithConn(m, &D.Conn{Conn: conn, UDPSize: client.UDPSize})
	return reply, err
}

func (c *client) ResetConnection() {}

func newClient(addr string, resolver resolver.Resolver, netType string, params map[string]string, proxyAdapter C.ProxyAdapter, proxyName string) *client {
	host, port, _ := net.SplitHostPort(addr)
	c := &client{
		port:   port,
		host:   host,
		dialer: newDNSDialer(resolver, proxyAdapter, proxyName),
		schema: "udp",
	}
	if strings.HasPrefix(netType, "tcp") {
		c.schema = "tcp"
	}
	return c
}
