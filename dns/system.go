package dns

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/mihomo/component/platformnetwork"
	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"

	D "github.com/miekg/dns"
)

const (
	SystemDnsFlushTime   = 5 * time.Minute
	SystemDnsDeleteTimes = 12 // 12*5 = 60min
)

type systemDnsClient struct {
	disableTimes uint32
	dnsClient
}

type systemClient struct {
	mu                 sync.Mutex
	dnsClients         map[string]*systemDnsClient
	lastFlush          time.Time
	defaultNS          []dnsClient
	platformGeneration uint64
	platformClients    []dnsClient
}

var ErrNoSystemDNS = errors.New("platform network has no system DNS")

func (c *systemClient) getDnsClients(ctx context.Context) ([]dnsClient, error) {
	generation, online, endpoints, managed := platformnetwork.DNS()
	// A queued exchange must select endpoints from the snapshot that admitted it.
	if expected, ok := ctx.Value(networkEpochKey{}).(networkEpoch); ok && (!managed || generation != expected.generation) {
		return nil, errDNSNetworkChanged
	}
	if !managed {
		return c.getNativeDnsClients()
	}
	if !online || len(endpoints) == 0 {
		return nil, ErrNoSystemDNS
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.platformGeneration != generation {
		nameservers := make([]NameServer, 0, len(endpoints))
		for _, endpoint := range endpoints {
			nameservers = append(nameservers, NameServer{Addr: endpoint, Net: "udp"})
		}
		c.platformClients = transform(nameservers, nil)
		c.platformGeneration = generation
	}
	clients := make([]dnsClient, 0, len(c.platformClients))
	for i, client := range c.platformClients {
		endpoint := endpoints[i]
		host := netip.MustParseAddrPort(endpoint).Addr().String()
		if !resolver.IsSystemDnsBlacklisted(host, endpoint) {
			clients = append(clients, client)
		}
	}
	if len(clients) == 0 {
		return nil, ErrNoSystemDNS
	}
	return clients, nil
}

func (c *systemClient) ExchangeContext(ctx context.Context, m *D.Msg) (msg *D.Msg, err error) {
	dnsClients, err := c.getDnsClients(ctx)
	_, managed := platformnetwork.Generation()
	if len(dnsClients) == 0 && len(c.defaultNS) > 0 && !managed {
		dnsClients = c.defaultNS
		err = nil
	}
	if err != nil {
		return
	}
	msg, _, err = batchExchange(ctx, dnsClients, m)
	return
}

// Address implements dnsClient
func (c *systemClient) Address() string {
	dnsClients, _ := c.getDnsClients(context.Background())
	isDefault := ""
	_, managed := platformnetwork.Generation()
	if len(dnsClients) == 0 && len(c.defaultNS) > 0 && !managed {
		dnsClients = c.defaultNS
		isDefault = "[defaultNS]"
	}
	addrs := make([]string, 0, len(dnsClients))
	for _, c := range dnsClients {
		addrs = append(addrs, c.Address())
	}
	return fmt.Sprintf("system%s(%s)", isDefault, strings.Join(addrs, ","))
}

var _ dnsClient = (*systemClient)(nil)

func newSystemClient() *systemClient {
	return &systemClient{
		dnsClients: map[string]*systemDnsClient{},
	}
}

// Each embedded run gets its own system resolver, cache and singleflight group.
var systemRunResolver atomic.Pointer[Resolver]

func (r *Resolver) activeResolver() *Resolver {
	if r != nil && r.system {
		if active := systemRunResolver.Load(); active != nil {
			return active
		}
	}
	return r
}

func SetSystemResolverRun(run C.RunWork) {
	if run == nil {
		systemRunResolver.Store(nil)
		return
	}
	systemRunResolver.Store(newSystemResolver(run).Resolver)
}

func newSystemResolver(run C.RunWork) Resolvers {
	r := NewResolver(Config{Run: run})
	c := newSystemClient()
	c.defaultNS = transform([]NameServer{{Addr: "114.114.114.114:53"}, {Addr: "8.8.8.8:53"}}, nil)
	r.main = []dnsClient{c}
	return r
}

func init() {
	r := newSystemResolver(nil)
	r.system = true
	resolver.SystemResolver = r
}
