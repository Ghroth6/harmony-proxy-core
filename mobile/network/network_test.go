package network_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/dialer"
	"github.com/metacubex/mihomo/component/resolver"
	"github.com/metacubex/mihomo/dns"
	"github.com/metacubex/mihomo/mobile/network"
	D "github.com/miekg/dns"
)

func TestVpnLeaseUsesTheActuallyPublishedSnapshot(t *testing.T) {
	const environment = "CLASHOH_NETWORK_TEST_PROCESS"
	if os.Getenv(environment) == "" {
		child := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$", "-test.timeout=15s", "-test.v")
		child.Env = append(os.Environ(), environment+"=1")
		if output, err := child.CombinedOutput(); err != nil {
			t.Fatalf("network test process: %v\n%s", err, output)
		}
		return
	}
	var unexpectedDials atomic.Int32
	dialer.DefaultSocketHook = func(_, address string, _ syscall.RawConn) error {
		endpoint, err := netip.ParseAddrPort(address)
		if err != nil || !endpoint.Addr().IsLoopback() {
			unexpectedDials.Add(1)
			return errors.New("DNS test fixture only permits loopback")
		}
		return nil
	}
	if lease, code := network.Acquire(1); lease != nil || code != "NETWORK_GENERATION_MISMATCH" {
		t.Fatalf("absent snapshot was accepted: %v %s", lease, code)
	}
	if offline := network.Submit("offline", []byte(`{"schemaVersion":1,"generation":1,"networkId":0,"vpn":false,"online":false,"dns":[],"interfaces":[]}`)); offline.Category != "published" {
		t.Fatalf("offline receipt: %+v", offline)
	}
	if lease, code := network.Acquire(1); lease != nil || code != "NETWORK_OFFLINE" {
		t.Fatalf("offline snapshot allowed startup: %v %s", lease, code)
	}
	dnsAddress, queries := dnsFixture(t)
	input := func(generation int, endpoints string) []byte {
		return []byte(fmt.Sprintf(`{"schemaVersion":1,"generation":%d,"networkId":73,"vpn":false,"online":true,"dns":%s,"interfaces":[{"name":"fixture","index":0,"mtu":1500,"up":true,"addresses":["127.0.0.1/8"],"routes":[]}]}`, generation, endpoints))
	}
	withDNS := fmt.Sprintf("[%q]", dnsAddress)
	if receipt := network.Submit("dns", input(2, withDNS)); receipt.Category != "published" || receipt.Generation != 2 {
		t.Fatalf("DNS snapshot receipt: %+v", receipt)
	}
	lease, code := network.Acquire(2)
	if lease == nil || code != "" {
		t.Fatalf("acquire online snapshot: %v %s", lease, code)
	}
	defer lease.Release()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	const host = "snapshot-system-dns.example"
	answer, err := resolver.SystemResolver.LookupIPv4(ctx, host)
	if err != nil || len(answer) != 1 || answer[0] != netip.MustParseAddr("203.0.113.19") || queries.Load() != 1 {
		t.Fatalf("the actual resolver did not use the snapshot DNS: %v %v, %d requests", answer, err, queries.Load())
	}
	if receipt := network.Submit("while-running", input(3, "[]")); receipt.Category != "busy" || receipt.Generation != 3 {
		t.Fatalf("runtime path was replaced while leased: %+v", receipt)
	}
	lease.Release()
	if receipt := network.Submit("no-dns", input(3, "[]")); receipt.Category != "published" || receipt.Generation != 3 {
		t.Fatalf("empty DNS snapshot: %+v", receipt)
	}
	if previous, code := network.Acquire(2); previous != nil || code != "NETWORK_GENERATION_MISMATCH" {
		t.Fatalf("superseded snapshot accepted: %v %s", previous, code)
	}
	if response, err := resolver.SystemResolver.LookupIPv4(ctx, host); !errors.Is(err, dns.ErrNoSystemDNS) ||
		len(response) != 0 || queries.Load() != 1 || unexpectedDials.Load() != 0 {
		t.Fatalf("empty DNS used stale cache or another query: %v %v, %d queries", response, err, queries.Load())
	}
	if receipt := network.Submit("stale", input(2, withDNS)); receipt.Category != "stale" {
		t.Fatalf("stale network changed state: %+v", receipt)
	}
	if receipt := network.Submit("vpn", []byte(`{"schemaVersion":1,"generation":4,"networkId":0,"vpn":true,"online":false,"dns":[],"interfaces":[]}`)); receipt.Category != "invalid" || receipt.Generation != 4 {
		t.Fatalf("VPN input was accepted or lost its request identity: %+v", receipt)
	}
	numeric, code := network.Acquire(3)
	if numeric == nil || code != "" {
		t.Fatalf("online numeric route unnecessarily required DNS: %v %s", numeric, code)
	}
	offlineUpdate := []byte(`{"schemaVersion":1,"generation":4,"ownerGeneration":3,"networkId":0,"vpn":false,"online":false,"dns":[],"interfaces":[]}`)
	if receipt := network.Submit("loss", offlineUpdate); receipt.Category != "published" {
		t.Fatalf("live loss of the active network: %+v", receipt)
	}
	if response, err := resolver.SystemResolver.LookupIPv4(ctx, host); err == nil || len(response) != 0 || queries.Load() != 1 {
		t.Fatalf("offline lookup reached an old resolver: %v %v, %d queries", response, err, queries.Load())
	}
	update := func(owner, next int) []byte {
		return []byte(fmt.Sprintf(`{"ownerGeneration":%d,%s`, owner, input(next, withDNS)[1:]))
	}
	if receipt := network.Submit("retired", update(2, 5)); receipt.Category != "stale" {
		t.Fatalf("retired owner published a new network: %+v", receipt)
	}
	if receipt := network.Submit("restored", update(3, 5)); receipt.Category != "published" {
		t.Fatalf("active run could not recover its DNS: %+v", receipt)
	}
	if answer, err := resolver.SystemResolver.LookupIPv4(ctx, host); err != nil || len(answer) != 1 || queries.Load() != 2 {
		t.Fatalf("restored query did not reach the resolver: %v %v, %d queries", answer, err, queries.Load())
	}
	numeric.Release()
	if receipt := network.Submit("after-stop", update(3, 6)); receipt.Category != "stale" {
		t.Fatalf("retired callback replaced the network after stop: %+v", receipt)
	}
}

func dnsFixture(t *testing.T) (string, *atomic.Int32) {
	t.Helper()
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	count := &atomic.Int32{}
	server := &D.Server{PacketConn: conn, Handler: D.HandlerFunc(func(w D.ResponseWriter, q *D.Msg) {
		count.Add(1)
		body := new(D.Msg).SetReply(q)
		body.Answer = []D.RR{&D.A{
			Hdr: D.RR_Header{Name: q.Question[0].Name, Rrtype: D.TypeA, Class: D.ClassINET, Ttl: 600},
			A:   net.ParseIP("203.0.113.19"),
		}}
		_ = w.WriteMsg(body)
	})}
	ready := make(chan struct{})
	server.NotifyStartedFunc = func() { close(ready) }
	stopped := make(chan error, 1)
	go func() { stopped <- server.ActivateAndServe() }()
	t.Cleanup(func() {
		_ = server.Shutdown()
		<-stopped
	})
	select {
	case <-ready:
	case <-time.After(3 * time.Second):
		t.Fatal("DNS fixture did not start")
	}
	return conn.LocalAddr().String(), count
}
