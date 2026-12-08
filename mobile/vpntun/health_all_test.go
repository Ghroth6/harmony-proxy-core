//go:build with_gvisor

package vpntun_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/mobile/protection"
	"github.com/metacubex/mihomo/mobile/vpntun"
)

func TestNodeHealthAllUsesConfiguredTargetsAndDistinctStatusPredicates(t *testing.T) {
	home := vpnTestHome(t)
	if home == "" {
		return
	}
	var shared, other atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodHead {
			t.Error("health check should send HEAD")
		}
		switch r.URL.Path {
		case "/shared":
			shared.Add(1)
		case "/other":
			other.Add(1)
		default:
			t.Errorf("unexpected health target %q", r.URL.Path)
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
	input := []byte(fmt.Sprintf("mixed-port: %d\n", entry.Port) + strings.ReplaceAll(
		`unified-delay: false
proxy-providers:
  managed:
    type: inline
    payload: [{name: Example, type: direct}]
    health-check: {enable: false, url: 'ORIGIN/shared', expected-status: '204/205'}
  independent:
    type: inline
    payload: [{name: Independent, type: direct}]
    health-check: {enable: false, url: 'ORIGIN/shared', expected-status: 204}
proxy-groups:
  - {name: Same, type: select, use: [managed], url: 'ORIGIN/shared#group', expected-status: '204-205'}
  - {name: Different, type: select, use: [managed], url: 'ORIGIN/shared', expected-status: 418}
  - {name: HiddenOther, type: select, hidden: true, use: [managed], url: 'ORIGIN/other', expected-status: 204}
  - {name: FilteredOut, type: select, use: [managed], filter: '^No matches$', url: 'ORIGIN/skipped', expected-status: 204}
  - {name: CoreDefault, type: select, proxies: [REJECT]}
rules: ['MATCH,Same']
`, "ORIGIN", origin.URL))
	if state := engine.StartProxy(1, input, vpntun.ProxyOptions{Home: home, NetworkGeneration: 1, ConfigurationID: "test"}); state.State != "running" {
		t.Fatalf("start actual fixed core: %+v", state)
	}
	defer engine.Stop(1)
	query := vpntun.NodeRequest{RunIdentity: vpntun.RunIdentity{Generation: 1, ProfileRevision: 1, ConfigurationID: "test"}, Action: "query"}
	start := query
	start.Action, start.CheckScope = "health-start", "all"
	accepted := engine.Nodes(start)
	if accepted.Code != "" || len(accepted.HealthChecks) != 1 {
		t.Fatalf("all health admission: %+v", accepted)
	}
	id := accepted.HealthChecks[0].ID
	done := awaitNodeHealth(t, engine, query, id)
	batch := done.HealthChecks[0]
	if batch.Scope != "all" || batch.Name != "" || batch.State != "finished" || len(batch.Targets) != 5 {
		t.Fatalf("unexpected all health batch: %+v", batch)
	}
	want := map[[3]string]string{
		{"managed", origin.URL + "/shared", "204-205"}: "passed",
		{"managed", origin.URL + "/shared", "418"}:     "unexpected-status",
		{"managed", origin.URL + "/other", "204"}:      "passed",
		{"independent", origin.URL + "/shared", "204"}: "passed",
		{"CoreDefault", C.DefaultTestURL, "*"}:         "failed",
	}
	for _, target := range batch.Targets {
		key := [3]string{target.Provider, target.URL, target.ExpectedStatus}
		state, ok := want[key]
		if !ok || len(target.Members) != 1 || target.Members[0].State != state {
			t.Fatalf("unexpected health result: %+v", target)
		}
		delete(want, key)
	}
	for _, group := range done.Groups {
		if group.Name == "Same" || group.Name == "Different" {
			if len(group.Members) != 1 || group.Members[0].DelayMs == nil || group.Members[0].DelayFailed {
				t.Errorf("routing history should use the successful predicate at %s: %+v", group.Name, group)
			}
		}
	}
	if shared.Load() != 3 || other.Load() != 1 {
		t.Fatalf("unexpected HTTP requests: shared=%d, distinct=%d", shared.Load(), other.Load())
	}
}

func TestNodeHealthAllCancelsTheExactBatchAndReloadRetiresIt(t *testing.T) {
	home := vpnTestHome(t)
	if home == "" {
		return
	}
	var delayed atomic.Bool
	delayed.Store(true)
	arrived, released := make(chan struct{}, 2), make(chan struct{}, 2)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		arrived <- struct{}{}
		if delayed.Load() {
			<-r.Context().Done()
			released <- struct{}{}
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer origin.Close()
	wait := func(event <-chan struct{}, name string) {
		t.Helper()
		select {
		case <-event:
		case <-time.After(2 * time.Second):
			t.Fatalf("no HTTP event: %s", name)
		}
	}
	var gate protection.Gate
	if status := gate.InstallDialerHook(); status != protection.Success {
		t.Fatalf("install physical socket gate: %d", status)
	}
	publishTestNetwork(t, 1)
	engine := vpntun.NewEngine(&gate)
	entry, udp := mixedPortFixture(t)
	_ = udp.Close()
	basic := fmt.Sprintf("mixed-port: %d\nunified-delay: false\n", entry.Port)
	input := []byte(basic + fmt.Sprintf("proxy-groups:\n - {name: Current, type: select, proxies: [DIRECT], url: %q}\nrules: ['MATCH,Current']\n", origin.URL))
	if state := engine.StartProxy(1, input, vpntun.ProxyOptions{Home: home, NetworkGeneration: 1, ConfigurationID: "test"}); state.State != "running" {
		t.Fatalf("start: %+v", state)
	}
	defer engine.Stop(1)
	query := vpntun.NodeRequest{RunIdentity: vpntun.RunIdentity{Generation: 1, ProfileRevision: 1, ConfigurationID: "test"}, Action: "query"}
	start := query
	start.Action, start.CheckScope = "health-start", "all"
	first := engine.Nodes(start)
	if first.Code != "" || len(first.HealthChecks) != 1 {
		t.Fatalf("first check rejected: %+v", first)
	}
	wait(arrived, "first check connected")
	cancel := start
	cancel.Action, cancel.CheckID = "health-cancel", first.HealthChecks[0].ID
	cancelled := engine.Nodes(cancel)
	if cancelled.Code != "" || cancelled.HealthChecks[0].State != "cancelled" {
		t.Fatalf("exact cancellation was not acknowledged: %+v", cancelled)
	}
	delayed.Store(false)
	second := engine.Nodes(start)
	if second.Code != "" || len(second.HealthChecks) != 1 || second.HealthChecks[0].ID <= cancel.CheckID {
		t.Fatalf("reopen did not receive a new ID: %+v", second)
	}
	id := second.HealthChecks[0].ID
	if stale := engine.Nodes(cancel); stale.Code != "NODES_CHECK_CHANGED" {
		t.Fatalf("old cancel touched the new batch: %+v", stale)
	}
	wait(released, "first check disconnected")
	wait(arrived, "second check connected")
	finished := awaitNodeHealth(t, engine, query, id).HealthChecks[0]
	if finished.ID != id || finished.State != "finished" || finished.Targets[0].Members[0].State != "passed" {
		t.Fatalf("the cancelled work changed the newer batch: %+v", finished)
	}
	result := engine.Reload(1, 1, []byte(basic))
	if !result.Applied {
		t.Fatalf("reload: %+v", result)
	}
	if old := engine.Nodes(start); old.Code != "NODES_RUN_CHANGED" {
		t.Fatalf("old applied revision still accepted a new batch: %+v", old)
	}
	start.ProfileRevision = result.ProfileRevision
	empty := engine.Nodes(start)
	if empty.Code != "NODES_NO_HEALTH_TARGET" || len(empty.HealthChecks) != 0 {
		t.Fatalf("no targets should leave an empty check directory: %+v", empty)
	}
	if stopped := engine.Stop(1); stopped.State != "stopped" {
		t.Fatalf("stop: %+v", stopped)
	}
	if gone := engine.Nodes(start); gone.Code != "NODES_RUN_CHANGED" {
		t.Fatalf("stopped run still accepted a new batch: %+v", gone)
	}
}
