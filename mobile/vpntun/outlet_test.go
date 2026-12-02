//go:build with_gvisor

package vpntun_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/mobile/protection"
	"github.com/metacubex/mihomo/mobile/vpntun"
	"github.com/metacubex/mihomo/tunnel"
)

func TestOutletFollowsEffectiveRoutingAndUsesOnlyRecordedDelay(t *testing.T) {
	home := vpnTestHome(t)
	if home == "" {
		return
	}
	var gate protection.Gate
	if gate.InstallDialerHook() != protection.Success {
		t.Fatal("socket gate")
	}
	publishTestNetwork(t, 1)
	engine := vpntun.NewEngine(&gate)
	defer engine.Stop(1)
	port, udp := mixedPortFixture(t)
	defer udp.Close()
	base := fmt.Sprintf("port: %d\nproxies: [{name: unused, type: http, server: 127.0.0.1, port: 9}]\nproxy-groups: [{name: selected, type: select, proxies: [DIRECT, unused]}]\n", port.Port)
	input := []byte(base + "rules: ['MATCH,selected']\n")
	if started := engine.StartProxy(1, input, vpntun.ProxyOptions{Home: home, NetworkGeneration: 1}); started.State != "running" {
		t.Fatal(started)
	}
	check := func(revision uint64, kind, name string) *uint16 {
		t.Helper()
		sample := engine.Traffic(1).Sample
		if sample == nil || sample.Outlet.ProfileRevision != revision || sample.Outlet.Kind != kind || sample.Outlet.Name != name {
			t.Fatalf("outlet: %+v", sample)
		}
		return sample.Outlet.DelayMs
	}
	if delay := check(1, "single", "DIRECT"); delay != nil {
		t.Fatal("unsampled route reported latency", *delay)
	}
	probe := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(15 * time.Millisecond)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer probe.Close()
	if _, err := tunnel.Proxies()["DIRECT"].URLTest(context.Background(), probe.URL, nil); err != nil {
		t.Fatal(err)
	}
	if delay := check(1, "single", "DIRECT"); delay == nil || *delay == 0 {
		t.Fatal("missing existing measurement")
	}
	split := []byte(base + "rules: ['DOMAIN,video.example,unused','MATCH,selected']\n")
	if loaded := engine.Reload(1, 1, split); !loaded.Applied {
		t.Fatal(loaded)
	}
	check(2, "split", "")
	if mode := engine.SessionMode(1, "direct"); mode.Code != "" {
		t.Fatal(mode)
	}
	check(2, "single", "DIRECT")
	engine.Stop(1)
	if engine.Traffic(1).Sample != nil {
		t.Fatal("retired outlet remained visible")
	}
}

func TestOutletAccountsForAStreamThatSurvivesReload(t *testing.T) {
	home := vpnTestHome(t)
	if home == "" {
		return
	}
	var gate protection.Gate
	if gate.InstallDialerHook() != protection.Success {
		t.Fatal("socket gate")
	}
	publishTestNetwork(t, 1)
	engine := vpntun.NewEngine(&gate)
	defer engine.Stop(1)
	port, udp := mixedPortFixture(t)
	udp.Close()
	base := fmt.Sprintf("mixed-port: %d\nproxies: [{name: alternate, type: direct}]\n", port.Port)
	if start := engine.StartProxy(1, []byte(base+"rules: ['MATCH,DIRECT']\n"), vpntun.ProxyOptions{Home: home, NetworkGeneration: 1}); start.State != "running" {
		t.Fatal(start)
	}
	flow := connectEcho(t, port, startEcho(t))
	defer flow.Close()
	echo(t, flow)
	if next := engine.Reload(1, 1, []byte(base+"rules: ['MATCH,alternate']\n")); !next.Applied {
		t.Fatal(next)
	}
	echo(t, flow)
	sample := engine.Traffic(1).Sample
	if sample == nil || sample.Outlet.Kind == "single" {
		t.Fatalf("old flow still uses DIRECT: %+v", sample)
	}
}

func TestOutletTracksEffectiveRulesAfterDisableAndReenable(t *testing.T) {
	home := vpnTestHome(t)
	if home == "" {
		return
	}
	var gate protection.Gate
	if gate.InstallDialerHook() != protection.Success {
		t.Fatal("socket gate")
	}
	publishTestNetwork(t, 1)
	engine := vpntun.NewEngine(&gate)
	defer engine.Stop(1)
	port, udp := mixedPortFixture(t)
	defer udp.Close()
	input := fmt.Sprintf("port: %d\nproxies: [{name: alternate, type: direct}]\nrules: ['MATCH,DIRECT', 'MATCH,alternate']\n", port.Port)
	if result := engine.StartProxy(1, []byte(input), vpntun.ProxyOptions{Home: home, NetworkGeneration: 1}); result.State != "running" {
		t.Fatal(result)
	}
	check := func(want string) {
		t.Helper()
		s := engine.Traffic(1).Sample
		if s == nil || s.Outlet.Kind != "single" || s.Outlet.Name != want {
			t.Fatalf("effective outlet want %s, got %+v", want, s)
		}
	}
	check("DIRECT")
	rules := tunnel.Rules()
	first := rules[0].(C.RuleWrapper)
	first.SetDisabled(true)
	check("alternate")
	first.SetDisabled(false)
	check("DIRECT")
	first.SetDisabled(true)
	check("alternate")
	rules[1].(C.RuleWrapper).SetDisabled(true)
	check("DIRECT")
	first.SetDisabled(false)
	check("DIRECT")
	rules[1].(C.RuleWrapper).SetDisabled(false)
	check("DIRECT")
	// A duplicate target after an enabled MATCH cannot make earlier disabled rules live.
	updated := fmt.Sprintf("port: %d\nproxies: [{name: alternate, type: direct}]\nrules: ['DOMAIN,before.test,alternate', 'MATCH,DIRECT', 'DOMAIN,after.test,alternate']\n", port.Port)
	if result := engine.Reload(1, 1, []byte(updated)); !result.Applied {
		t.Fatal(result)
	}
	checkSplit := func() {
		t.Helper()
		sample := engine.Traffic(1).Sample
		if sample == nil || sample.Outlet.Kind != "split" {
			t.Fatalf("expected split: %+v", sample)
		}
	}
	checkSplit()
	first = tunnel.Rules()[0].(C.RuleWrapper)
	first.SetDisabled(true)
	check("DIRECT")
	first.SetDisabled(false)
	checkSplit()

}
