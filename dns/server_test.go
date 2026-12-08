package dns_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter/inbound"
	servers "github.com/metacubex/mihomo/dns"
	"github.com/miekg/dns"
)

type fixedDNSReply struct{}

func (fixedDNSReply) ServeMsg(_ context.Context, request *dns.Msg) (*dns.Msg, error) {
	reply := new(dns.Msg).SetReply(request)
	answer, err := dns.NewRR(fmt.Sprintf("%s 60 IN A 192.0.2.8", request.Question[0].Name))
	if err != nil {
		return nil, err
	}
	reply.Answer = []dns.RR{answer}
	return reply, nil
}

func TestStandaloneDNSKeepsAvailableTransportAfterOtherBindFails(t *testing.T) {
	tcp, reservation := servers.ReserveTestDNSPorts(t)
	defer tcp.Close()
	address := tcp.Addr().String()
	_ = reservation.Close()
	servers.ReCreateServer(address, inbound.NewListenConfig(), fixedDNSReply{})
	defer servers.ReCreateServer("", nil, nil)
	client := &dns.Client{Net: "udp", Timeout: time.Second}
	reply, _, err := client.Exchange(new(dns.Msg).SetQuestion("partial.test.", dns.TypeA), address)
	if err != nil || reply == nil || len(reply.Answer) != 1 {
		t.Fatalf("standalone resolver lost its UDP listener: %v, %v", reply, err)
	}
}
