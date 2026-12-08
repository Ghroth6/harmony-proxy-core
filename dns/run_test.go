package dns

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/tunnel"
	D "github.com/miekg/dns"
)

type heldDNSClient struct {
	entered, cancelled, release chan struct{}
	calls                       atomic.Int32
}

func (c *heldDNSClient) Address() string  { return "held" }
func (c *heldDNSClient) ResetConnection() {}
func (c *heldDNSClient) ExchangeContext(ctx context.Context, _ *D.Msg) (*D.Msg, error) {
	if c.calls.Add(1) == 1 {
		close(c.entered)
	}
	<-ctx.Done()
	close(c.cancelled)
	<-c.release
	return nil, ctx.Err()
}
func awaitWorker(t *testing.T, ch <-chan struct{}) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(2 * time.Second):
		t.Fatal("worker did not reach expected state")
	}
}

func TestResolverRunCancelsActualUpstreamAndWaits(t *testing.T) {
	for _, system := range []bool{false, true} {
		name := "configured"
		if system {
			name = "system"
		}
		t.Run(name, func(t *testing.T) {
			run := tunnel.NewRun()
			defer run.Seal()
			client := &heldDNSClient{entered: make(chan struct{}), cancelled: make(chan struct{}), release: make(chan struct{})}
			rs := NewResolver(Config{Run: run})
			rs.main = []dnsClient{client}
			in := rs.Resolver
			if system {
				SetSystemResolverRun(run)
				defer SetSystemResolverRun(nil)
				systemRunResolver.Load().main = []dnsClient{client}
				in = &Resolver{system: true}
			}
			caller, releaseCaller := context.WithCancel(context.Background())
			query := new(D.Msg).SetQuestion("run.invalid.", D.TypeA)
			result := make(chan error, 1)
			go func() { _, err := in.ExchangeContext(caller, query); result <- err }()
			awaitWorker(t, client.entered)
			releaseCaller()
			select {
			case err := <-result:
				if !errors.Is(err, context.Canceled) {
					t.Fatal(err)
				}
			case <-time.After(time.Second):
				t.Fatal("caller did not detach")
			}
			run.Seal()
			awaitWorker(t, client.cancelled)
			joined := make(chan struct{})
			go func() {
				if err := run.Wait(); err != nil {
					t.Error(err)
				}
				close(joined)
			}()
			select {
			case <-joined:
				t.Fatal("run settled with outstanding DNS socket")
			default:
			}
			close(client.release)
			awaitWorker(t, joined)
			if _, err := in.ExchangeContext(context.Background(), query); !errors.Is(err, context.Canceled) {
				t.Fatal(err)
			}
			if got := client.calls.Load(); got != 1 {
				t.Fatalf("upstream calls after cancellation: %d", got)
			}
		})
	}
}
