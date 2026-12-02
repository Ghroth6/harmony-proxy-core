//go:build with_gvisor

package vpntun_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/mobile/protection"
	"github.com/metacubex/mihomo/mobile/vpntun"
)

func TestNodeHealthUsesProviderTargetsAndActualHEADResults(t *testing.T) {
	home := vpnTestHome(t)
	if home == "" {
		return
	}
	var calls sync.Map
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Store(r.URL.Path, r.Method)
		switch r.URL.Path {
		case "/ok":
			w.WriteHeader(http.StatusNoContent)
		case "/status":
			w.WriteHeader(http.StatusTeapot)
		case "/timeout":
			<-r.Context().Done()
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer origin.Close()
	var gate protection.Gate
	if status := gate.InstallDialerHook(); status != protection.Success {
		t.Fatalf("install physical socket gate: %d", status)
	}
	publishTestNetwork(t, 1)
	engine := vpntun.NewEngine(&gate)
	entry, udp := mixedPortFixture(t)
	_ = udp.Close()
	input := []byte(fmt.Sprintf(`mixed-port: %d
unified-delay: false
proxy-providers:
  managed:
    type: inline
    payload: [{name: Example, type: direct}]
    health-check: {enable: false, url: %s/ok, timeout: 90, expected-status: 204}
proxy-groups:
  - {name: Current, type: select, use: [managed], url: %s/status, expected-status: 204}
  - {name: Other, type: select, use: [managed], url: %s/timeout, expected-status: 204}
rules: ['MATCH,Current']
`, entry.Port, origin.URL, origin.URL, origin.URL))
	if state := engine.StartProxy(1, input, vpntun.ProxyOptions{Home: home, NetworkGeneration: 1, ConfigurationID: "test"}); state.State != "running" {
		t.Fatalf("start actual fixed core: %+v", state)
	}
	defer engine.Stop(1)
	query := vpntun.NodeRequest{RunIdentity: vpntun.RunIdentity{Generation: 1, ProfileRevision: 1, ConfigurationID: "test"}, Action: "query"}
	initial := engine.Nodes(query)
	if len(initial.Groups) != 2 || initial.Groups[0].Members[0].DelayFailed || initial.Groups[0].Members[0].DelayMs != nil || len(initial.HealthChecks) != 0 {
		t.Fatalf("expected unmeasured directory before the explicit action: %+v", initial)
	}
	start := query
	start.Action, start.CheckScope, start.Group, start.Revision = "health-start", "group", "Current", initial.Groups[0].Revision
	accepted := engine.Nodes(start)
	if accepted.Code != "" || len(accepted.HealthChecks) != 1 || accepted.HealthChecks[0].State != "running" || accepted.HealthChecks[0].ID == 0 {
		t.Fatalf("start did not admit actual tests: %+v", accepted)
	}
	done := awaitNodeHealth(t, engine, query)
	batch := done.HealthChecks[0]
	if batch.Scope != "group" || batch.Name != "Current" || len(batch.Targets) != 3 {
		t.Fatalf("batch did not use the provider's configured targets: %+v", batch)
	}
	want := map[string]string{"/ok": "passed", "/status": "unexpected-status", "/timeout": "timeout"}
	for _, target := range batch.Targets {
		path := strings.TrimPrefix(target.URL, origin.URL)
		if target.Provider != "managed" || target.ExpectedStatus != "204" || target.TimeoutMs != 90 || len(target.Members) != 1 {
			t.Fatalf("incorrect target or measured membership: %+v", target)
		}
		member := target.Members[0]
		if member.Name != "Example" || member.State != want[path] || (path == "/ok") != (member.DelayMs > 0) ||
			(path == "/status" && member.HTTPStatus != 418) {
			t.Fatalf("incorrect actual measurement on %s: %+v", path, member)
		}
		if method, seen := calls.Load(path); !seen || method != http.MethodHead {
			t.Fatalf("no observed HEAD request to %s: %v", path, method)
		}
	}
	if done.Groups[0].Members[0].DelayMs != nil || !done.Groups[0].Members[0].DelayFailed ||
		!done.Groups[1].Members[0].DelayFailed || done.Groups[1].Members[0].DelayMs != nil {
		t.Fatalf("display borrowed the successful result from a different URL: %+v", done.Groups)
	}
	start.CheckScope, start.Group, start.Revision = "provider", "managed", ""
	accepted = engine.Nodes(start)
	if accepted.Code != "" || len(accepted.HealthChecks) != 2 {
		t.Fatalf("direct provider check did not start: %+v", accepted)
	}
	id := accepted.HealthChecks[1].ID
	provider := awaitNodeHealth(t, engine, query, id).HealthChecks[1]
	if provider.Scope != "provider" || provider.Name != "managed" || len(provider.Targets) != 3 ||
		provider.Targets[0].Members[0].State != "passed" {
		t.Fatalf("unexpected provider measurement batch: %+v", provider)
	}
}

func TestNodeHealthCancelAndReloadJoinTheOldMeasurement(t *testing.T) {
	home := vpnTestHome(t)
	if home == "" {
		return
	}
	var delayed atomic.Bool
	entered, released := make(chan struct{}, 3), make(chan struct{}, 3)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if delayed.Load() {
			entered <- struct{}{}
			<-r.Context().Done()
			released <- struct{}{}
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer origin.Close()
	var gate protection.Gate
	if status := gate.InstallDialerHook(); status != protection.Success {
		t.Fatalf("install physical socket gate: %d", status)
	}
	publishTestNetwork(t, 1)
	engine := vpntun.NewEngine(&gate)
	entry, udp := mixedPortFixture(t)
	_ = udp.Close()
	input := []byte(fmt.Sprintf("mixed-port: %d\nunified-delay: false\nproxy-groups:\n - {name: Current, type: select, proxies: [DIRECT], url: %q, timeout: 7500, expected-status: 204}\nrules: ['MATCH,Current']\n", entry.Port, origin.URL))
	if state := engine.StartProxy(1, input, vpntun.ProxyOptions{Home: home, NetworkGeneration: 1, ConfigurationID: "cancel"}); state.State != "running" {
		t.Fatalf("start: %+v", state)
	}
	defer engine.Stop(1)
	wait := func(signal <-chan struct{}, message string) {
		t.Helper()
		select {
		case <-signal:
		case <-time.After(2 * time.Second):
			t.Fatal(message)
		}
	}
	query := vpntun.NodeRequest{RunIdentity: vpntun.RunIdentity{Generation: 1, ProfileRevision: 1, ConfigurationID: "cancel"}, Action: "query"}
	start := query
	start.Action, start.CheckScope, start.Group = "health-start", "group", "Current"
	start.Revision = engine.Nodes(query).Groups[0].Revision
	if queued := engine.Nodes(start); queued.Code != "" {
		t.Fatalf("initial health admission: %+v", queued)
	}
	seen := awaitNodeHealth(t, engine, query)
	if seen.HealthChecks[0].Targets[0].Members[0].State != "passed" || seen.Groups[0].Members[0].DelayMs == nil {
		t.Fatalf("initial terminal measurement: %+v", seen)
	}
	delayed.Store(true)
	active := engine.Nodes(start)
	wait(entered, "second test did not reach the real HTTP destination")
	cancel := start
	cancel.Action, cancel.CheckID, cancel.Revision = "health-cancel", active.HealthChecks[0].ID, ""
	if result := engine.Nodes(cancel); result.Code != "" {
		t.Fatalf("exact cancel was rejected: %+v", result)
	}
	wait(released, "cancel did not close the active HTTP attempt")
	after := awaitNodeHealth(t, engine, query)
	if after.HealthChecks[0].State != "cancelled" || after.HealthChecks[0].Targets[0].Members[0].State != "cancelled" ||
		after.Groups[0].Members[0].DelayMs == nil || after.Groups[0].Members[0].DelayFailed {
		t.Fatalf("cancellation overwrote the earlier real measurement or reported a test failure: %+v", after)
	}
	next := engine.Nodes(start)
	if next.HealthChecks[0].ID == cancel.CheckID || engine.Nodes(cancel).Code != "NODES_CHECK_CHANGED" {
		t.Fatal("a retired cancel request targets the new check")
	}
	wait(entered, "third test did not reach the real HTTP destination")
	clock := time.Now()
	reloaded := engine.Reload(1, 1, append(input, []byte("log-level: warning\n")...))
	if !reloaded.Applied || time.Since(clock) > 3*time.Second {
		t.Fatalf("reload failed to cancel and join the old test: %+v", reloaded)
	}
	wait(released, "reload left the old HTTP attempt open")
	if old := engine.Nodes(query); old.Code != "NODES_RUN_CHANGED" {
		t.Fatalf("retired profile still answered: %+v", old)
	}
	query.ProfileRevision = 2
	fresh := engine.Nodes(query)
	if len(fresh.HealthChecks) != 0 || fresh.Groups[0].Members[0].DelayFailed ||
		fresh.Groups[0].Members[0].DelayMs != nil {
		t.Fatalf("old measurement was projected into the new profile: %+v", fresh)
	}
	start.ProfileRevision, start.Revision = 2, fresh.Groups[0].Revision
	if result := engine.Nodes(start); result.Code != "" {
		t.Fatalf("new revision did not admit its own measurement: %+v", result)
	}
	wait(entered, "new revision's test did not reach the destination")
	if stopped := engine.Stop(1); stopped.State != "stopped" {
		t.Fatalf("stop: %+v", stopped)
	}
	wait(released, "stop left an owned HTTP attempt open")
	if stopped := engine.Nodes(query); stopped.Code != "NODES_RUN_CHANGED" {
		t.Fatalf("stopped generation still accepted measurements: %+v", stopped)
	}
}

func TestNodeHealthRetainsActualFallbackRouting(t *testing.T) {
	home := vpnTestHome(t)
	if home == "" {
		return
	}
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		_, _ = fmt.Fprint(w, "actual fallback route")
	}))
	defer origin.Close()
	var gate protection.Gate
	if status := gate.InstallDialerHook(); status != protection.Success {
		t.Fatalf("install physical socket gate: %d", status)
	}
	publishTestNetwork(t, 1)
	engine := vpntun.NewEngine(&gate)
	entry, udp := mixedPortFixture(t)
	_ = udp.Close()
	input := []byte(fmt.Sprintf("mixed-port: %d\nunified-delay: false\nproxy-groups:\n - {name: Auto, type: fallback, proxies: [REJECT, DIRECT], url: %q, expected-status: 204}\nrules: ['MATCH,Auto']\n", entry.Port, origin.URL))
	if state := engine.StartProxy(1, input, vpntun.ProxyOptions{Home: home, NetworkGeneration: 1, ConfigurationID: "fallback"}); state.State != "running" {
		t.Fatalf("start: %+v", state)
	}
	defer engine.Stop(1)
	query := vpntun.NodeRequest{RunIdentity: vpntun.RunIdentity{Generation: 1, ProfileRevision: 1, ConfigurationID: "fallback"}, Action: "query"}
	start := query
	start.Action, start.CheckScope, start.Group = "health-start", "group", "Auto"
	start.Revision = engine.Nodes(query).Groups[0].Revision
	if admitted := engine.Nodes(start); admitted.Code != "" {
		t.Fatalf("actual automatic group's test was unavailable: %+v", admitted)
	}
	group := awaitNodeHealth(t, engine, query).Groups[0]
	if group.Now != "DIRECT" || group.Members[0].Selectable || !group.Members[0].DelayFailed ||
		group.Members[1].DelayMs == nil {
		t.Fatalf("core did not prefer the reachable member of the actual fallback group: %+v", group)
	}
	queryProxy(t, "http", entry, origin.URL, "actual fallback route")
}

func awaitNodeHealth(t *testing.T, engine *vpntun.Engine, query vpntun.NodeRequest, expected ...uint64) vpntun.NodeReply {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		reply := engine.Nodes(query)
		for _, batch := range reply.HealthChecks {
			if (len(expected) == 0 || batch.ID == expected[0]) && batch.State != "running" {
				return reply
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("health check did not settle")
	return vpntun.NodeReply{}
}
