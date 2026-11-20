//go:build with_gvisor

package vpntun_test

import (
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/metacubex/mihomo/mobile/protection"
	"github.com/metacubex/mihomo/mobile/vpntun"
	"github.com/miekg/dns"
)

func TestMobileDNSListenerRequiresBothSocketsBeforeRunning(t *testing.T) {
	home := vpnTestHome(t)
	if home == "" {
		return
	}
	var gate protection.Gate
	if status := gate.InstallDialerHook(); status != protection.Success {
		t.Fatalf("install protection: %d", status)
	}
	engine := vpntun.NewEngine(&gate)
	publishTestNetwork(t, 1)
	address, reservedUDP := mixedPortFixture(t)
	defer reservedUDP.Close()
	dnsAddress, dnsUDP := mixedPortFixture(t)
	_ = dnsUDP.Close()
	blocked, err := net.ListenTCP("tcp4", dnsAddress)
	if err != nil {
		t.Fatal(err)
	}
	defer blocked.Close()
	input := []byte(fmt.Sprintf("port: %d\nhosts: {ready.test: 192.0.2.25}\ndns: {enable: true, listen: %q, nameserver: ['system://']}\n",
		address.Port, dnsAddress.String()))
	options := vpntun.ProxyOptions{Home: home, NetworkGeneration: 1}
	first := engine.StartProxy(1, input, options)
	defer engine.Stop(1)
	if first.State != "stopped" || first.Code != "VPN_LISTENER_NOT_READY" {
		t.Fatalf("occupied DNS endpoint claimed adoption: %+v", first)
	}
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: dnsAddress.IP, Port: dnsAddress.Port})
	if err != nil {
		t.Fatalf("partial DNS UDP bind was retained: %v", err)
	}
	_ = udp.Close()
	_ = blocked.Close()
	if started := engine.StartProxy(2, input, options); started.State != "running" {
		t.Fatalf("both sockets are available: %+v", started)
	}
	defer engine.Stop(2)
	for _, protocol := range []string{"udp", "tcp"} {
		client := &dns.Client{Net: protocol, Timeout: time.Second}
		msg, _, err := client.Exchange(new(dns.Msg).SetQuestion("ready.test.", dns.TypeA), dnsAddress.String())
		if err != nil || msg == nil || len(msg.Answer) != 1 {
			t.Fatalf("did not answer over %s after startup returned: %v, %v", protocol, msg, err)
		}
		record, ok := msg.Answer[0].(*dns.A)
		if !ok || record.A.String() != "192.0.2.25" {
			t.Fatalf("wrong hosts answer over %s: %s", protocol, msg.Answer[0])
		}
	}
	if stopped := engine.Stop(2); stopped.State != "stopped" {
		t.Fatalf("stop DNS listeners: %+v", stopped)
	}
	assertPortReusable(t, dnsAddress)
	udp, err = net.ListenUDP("udp4", &net.UDPAddr{IP: dnsAddress.IP, Port: dnsAddress.Port})
	if err != nil {
		t.Fatalf("DNS UDP bind was retained after stop: %v", err)
	}
	_ = udp.Close()
}
