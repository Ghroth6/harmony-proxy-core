//go:build with_gvisor

package vpntun_test

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"
	"time"

	"fmt"
	"github.com/metacubex/gvisor/pkg/tcpip/checksum"
	"strings"
	"testing"

	"github.com/metacubex/mihomo/mobile/protection"
	"github.com/metacubex/mihomo/mobile/vpntun"
)

func TestInspectionReadsRulesAndClosesOnlyTheMatchingLiveSocket(t *testing.T) {
	home := vpnTestHome(t)
	if home == "" {
		return
	}
	var gate protection.Gate
	if gate.InstallDialerHook() != protection.Success {
		t.Fatal("socket protection unavailable")
	}
	publishTestNetwork(t, 1)
	engine := vpntun.NewEngine(&gate)
	entry, udp := mixedPortFixture(t)
	defer udp.Close()
	first, second := startEcho(t), startEcho(t)
	var raw strings.Builder
	fmt.Fprintf(&raw, "port: %d\nmode: rule\nproxy-groups: [{name: selected, type: select, proxies: [DIRECT]}]\nrules:\n", entry.Port)
	for i := 0; i < 36; i++ {
		fmt.Fprintf(&raw, "  - DOMAIN,test%d.example,DIRECT\n", i)
	}
	fmt.Fprintf(&raw, "  - DST-PORT,%d,selected\n  - MATCH,DIRECT\n", first.Port)
	opts := vpntun.ProxyOptions{Home: home, NetworkGeneration: 1, ConfigurationID: "inspection-test"}
	if got := engine.StartProxy(1, []byte(raw.String()), opts); got.State != "running" {
		t.Fatal(got)
	}
	defer engine.Stop(1)
	req := vpntun.InspectionRequest{RunIdentity: vpntun.RunIdentity{Generation: 1, ProfileRevision: 1, ConfigurationID: opts.ConfigurationID}, Action: "connections"}
	if got := engine.InspectRun(req); got.Code != "" || len(got.Connections) != 0 {
		t.Fatalf("empty source: %+v", got)
	}
	one, two := connectEcho(t, entry, first), connectEcho(t, entry, second)
	echo(t, one)
	echo(t, two)
	if got := engine.InspectRun(req); got.Code != "" || len(got.Connections) != 2 {
		t.Fatalf("two connections: %+v", got)
	}
	req.Query = first.String()
	got := engine.InspectRun(req)
	if got.Code != "" || len(got.Connections) != 1 {
		t.Fatalf("targeted read: %+v", got)
	}
	target := got.Connections[0]
	if target.Network != "tcp" || target.Target != first.String() || target.Upload < 1 || target.Download < 1 ||
		target.RulePayload != fmt.Sprint(first.Port) || target.Rule == "" || strings.Join(target.Chain, ",") != "DIRECT,selected" {
		t.Fatalf("real rule and chain: %+v", target)
	}
	req.Action, req.Query = "rules", "example"
	page := engine.InspectRun(req)
	if page.Code != "" || len(page.Rules) != 32 || page.Next == "" || page.Rules[0].Payload != "test0.example" {
		t.Fatalf("rules: %+v", page)
	}
	req.Cursor = page.Next
	if tail := engine.InspectRun(req); tail.Code != "" || len(tail.Rules) != 4 || tail.Next != "" || tail.Rules[0].Index != 32 {
		t.Fatalf("rules tail: %+v", tail)
	}
	req.Action, req.Query, req.Cursor, req.ID = "close", "", "", target.ID
	stale := req
	stale.Generation++
	if staleResult := engine.InspectRun(stale); staleResult.Code != "INSPECTION_RUN_CHANGED" {
		t.Fatal(staleResult)
	}
	echo(t, one)
	if closeResult := engine.InspectRun(req); closeResult.Code != "" {
		t.Fatal(closeResult)
	}
	assertEchoClosed(t, one)
	echo(t, two)
	if missing := engine.InspectRun(req); missing.Code != "INSPECTION_NOT_FOUND" {
		t.Fatal(missing)
	}
	if changed := engine.Reload(1, 1, []byte(raw.String())); !changed.Applied {
		t.Fatal(changed)
	}
	req.Action, req.ID = "connections", ""
	if old := engine.InspectRun(req); old.Code != "INSPECTION_RUN_CHANGED" || len(old.Connections) != 0 {
		t.Fatal(old)
	}
	req.ProfileRevision = 2
	if current := engine.InspectRun(req); current.Code != "" || len(current.Connections) != 1 {
		t.Fatal(current)
	}
	engine.Stop(1)
	if stopped := engine.InspectRun(req); stopped.Code != "INSPECTION_RUN_CHANGED" {
		t.Fatal(stopped)
	}
}

func TestInspectionCanCloseATrackedVPNDatagramFlow(t *testing.T) {
	home := vpnTestHome(t)
	if home == "" {
		return
	}
	host := hostPrivateIPv4(t)
	peer, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(host, 0)))
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	dest := peer.LocalAddr().(*net.UDPAddr).AddrPort()
	var gate protection.Gate
	if gate.InstallDialerHook() != protection.Success || gate.Register(1, func(_, _ uint64, _ uintptr) int32 { return protection.Success }) != protection.Success {
		t.Fatal("socket protection unavailable")
	}
	publishTestNetwork(t, 1)
	engine := vpntun.NewEngine(&gate)
	device := &packetDevice{input: make(chan []byte, 2), output: make(chan []byte, 4)}
	opts := vpntun.Options{Home: home, NetworkGeneration: 1, ConfigurationID: "inspection-vpn", MTU: 1500, Addresses: []string{"198.18.0.1/24"}}
	if start := engine.Start(1, device, []byte("mode: rule\nrules: ['MATCH,DIRECT']\n"), opts); start.State != "running" {
		t.Fatal(start)
	}
	defer engine.Stop(1)
	packet := udpFixture("inspection target")
	copy(packet[16:20], host.AsSlice())
	packet[10], packet[11] = 0, 0
	binary.BigEndian.PutUint16(packet[10:12], ^checksum.Checksum(packet[:20], 0))
	binary.BigEndian.PutUint16(packet[22:24], dest.Port())
	device.input <- packet
	peer.SetReadDeadline(time.Now().Add(3 * time.Second))
	var data [64]byte
	n, from, err := peer.ReadFromUDP(data[:])
	if err != nil || string(data[:n]) != "inspection target" {
		t.Fatalf("VPN packet did not reach its local target: %v", err)
	}
	if _, err = peer.WriteToUDP([]byte("inspection reply"), from); err != nil {
		t.Fatal(err)
	}
	select {
	case reply := <-device.output:
		if !bytes.HasSuffix(reply, []byte("inspection reply")) {
			t.Fatal("wrong VPN response")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no response through the VPN stack")
	}
	req := vpntun.InspectionRequest{RunIdentity: vpntun.RunIdentity{Generation: 1, ProfileRevision: 1, ConfigurationID: opts.ConfigurationID}, Action: "connections", Query: dest.String()}
	got := engine.InspectRun(req)
	if got.Code != "" || len(got.Connections) != 1 || got.Connections[0].Network != "udp" || len(got.Connections[0].Chain) == 0 {
		t.Fatal(got)
	}
	req.Action, req.Query, req.ID = "close", "", got.Connections[0].ID
	if closed := engine.InspectRun(req); closed.Code != "" {
		t.Fatal(closed)
	}
	req.Action, req.ID, req.Query = "connections", "", dest.String()
	if empty := engine.InspectRun(req); empty.Code != "" || len(empty.Connections) != 0 {
		t.Fatal(empty)
	}
	req.Action, req.Query = "rules", ""
	if rules := engine.InspectRun(req); rules.Code != "" || len(rules.Rules) != 1 || rules.Rules[0].Proxy != "DIRECT" {
		t.Fatal(rules)
	}
}

func TestInspectionRejectsMalformedCommands(t *testing.T) {
	base := `{"generation":1,"profileRevision":1,"configurationId":"test","action":"rules","cursor":"","query":"","id":""}`
	if _, err := vpntun.DecodeInspectionRequest([]byte(base)); err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{
		strings.Replace(base, `"action":"rules"`, `"action":"rules","action":"close"`, 1),
		strings.Replace(base, `"query":""`, `"unknown":7`, 1), base + base,
		strings.Replace(base, `"cursor":""`, `"cursor":"-1"`, 1),
		strings.Replace(base, `"action":"rules"`, `"action":"close"`, 1),
		strings.Replace(base, `"query":""`, `"query":"`+strings.Repeat("a", 257)+`"`, 1),
	} {
		if _, err := vpntun.DecodeInspectionRequest([]byte(raw)); err == nil {
			t.Fatalf("accepted %s", raw)
		}
	}
}
