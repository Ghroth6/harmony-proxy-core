//go:build with_gvisor

package vpntun_test

import (
	"fmt"
	"github.com/metacubex/mihomo/mobile/protection"
	RP "github.com/metacubex/mihomo/rules/provider"
	"github.com/metacubex/mihomo/tunnel"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/mobile/vpntun"
)

func TestProviderRequestRequiresAnExplicitKnownCategory(t *testing.T) {
	for _, input := range []string{`{"category":"rule"}`, `{"category":"proxy"}`} {
		if _, err := vpntun.DecodeProviderResourceRequest([]byte(input)); err != nil {
			t.Fatal(err)
		}
	}
	for _, input := range []string{`{}`, `{"category":"nodes"}`, `{"category":"proxy","category":"rule"}`, `{"category":"proxy","other":true}`, `{"category":"rule"} {}`} {
		if _, err := vpntun.DecodeProviderResourceRequest([]byte(input)); err == nil {
			t.Fatalf("accepted %s", input)
		}
	}
}

func TestProviderWindowAndV1CursorShareBoundedResults(t *testing.T) {
	requests := []struct {
		input       string
		next, count int
	}{
		{`{"category":"rule","action":"list","offset":64,"limit":2}`, 0, 68},
		{`{"category":"rule","action":"list","cursor":64}`, 66, -1},
	}
	for _, row := range requests {
		command, err := vpntun.DecodeProviderResourceRequest([]byte(row.input))
		if err != nil || command.Window.Offset != 64 {
			t.Fatalf("could not decode %s: %v", row.input, err)
		}
		result := command.Receipt("q", vpntun.ProviderResourceReceipt{Category: "rule", Total: 68, Items: []vpntun.ProviderResourceItem{{Name: "a"}, {Name: "b"}}})
		if result.NextCursor != row.next || row.count < 0 && result.Count != nil || row.count >= 0 && (result.Count == nil || *result.Count != row.count) {
			t.Fatalf("wrong wire projection for %s: %+v", row.input, result)
		}
	}
	for _, raw := range []string{
		`{"category":"proxy","action":"list","cursor":1,"offset":1,"limit":1}`,
		`{"category":"proxy","action":"list","offset":-1,"limit":1}`,
		`{"category":"rule","action":"list","offset":1,"limit":65}`,
		`{"category":"rule","action":"list","offset":1}`,
		`{"category":"rule","action":"update","offset":0,"limit":1}`,
	} {
		if _, err := vpntun.DecodeProviderResourceRequest([]byte(raw)); err == nil {
			t.Fatalf("accepted invalid range: %s", raw)
		}
	}
}

// Both namespaces use a provider called shared and can issue the same numeric attempt.
// Cancellation must still address one category in one exact graph.
func TestProviderCancellationSeparatesOverlappingCategoriesAndRunIdentities(t *testing.T) {
	home := vpnTestHome(t)
	if home == "" {
		return
	}
	port, udp := mixedPortFixture(t)
	_ = udp.Close()
	var pause atomic.Bool
	proxyEntered, ruleEntered := make(chan struct{}), make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxy := r.URL.Path == "/proxy"
		if pause.Load() {
			if proxy {
				close(proxyEntered)
			} else {
				close(ruleEntered)
			}
			select {
			case <-r.Context().Done():
				return
			case <-release:
			}
		}
		if proxy {
			fmt.Fprintln(w, "proxies: [{name: one, type: direct}]")
		} else {
			fmt.Fprintln(w, "payload: [shared.example]")
		}
	}))
	defer source.Close()
	defer unblock()
	input := []byte(fmt.Sprintf(`mixed-port: %d
proxy-providers:
  shared: {type: http, url: "%s/proxy", proxy: DIRECT}
rule-providers:
  shared: {type: http, url: "%s/rule", behavior: domain}
proxy-groups:
  - {name: Pick, type: select, proxies: [DIRECT], use: [shared]}
rules: ['RULE-SET,shared,REJECT', 'MATCH,DIRECT']
`, port.Port, source.URL, source.URL))
	const identity = "same-name"
	options := vpntun.ProxyOptions{Home: home, NetworkGeneration: 1, ConfigurationID: identity}
	publishTestNetwork(t, 1)
	var gate protection.Gate
	if gate.InstallDialerHook() != protection.Success {
		t.Fatal("install hook")
	}
	engine := vpntun.NewEngine(&gate)
	if state := engine.StartProxy(1, input, options); state.State != "running" {
		t.Fatalf("start: %+v", state)
	}
	defer engine.Stop(1)
	req := vpntun.ProviderResourceRequest{RunIdentity: vpntun.RunIdentity{Generation: 1, ProfileRevision: 1, ConfigurationID: identity}, Name: "shared", Action: "update"}
	rule := req
	rule.Category = "rule"
	proxy := req
	proxy.Category = "proxy"
	previousRule := tunnel.RuleProviders()["shared"].(*RP.RuleSetProvider)
	pause.Store(true)
	proxyDone, ruleDone := make(chan vpntun.ProviderResourceReceipt, 1), make(chan vpntun.ProviderResourceReceipt, 1)
	go func() { proxyDone <- engine.ProviderResources(proxy) }()
	go func() { ruleDone <- engine.ProviderResources(rule) }()
	for _, entered := range []chan struct{}{proxyEntered, ruleEntered} {
		select {
		case <-entered:
		case <-time.After(3 * time.Second):
			t.Fatal("provider update never reached origin")
		}
	}
	list := func(query vpntun.ProviderResourceRequest) vpntun.ProviderResourceItem {
		query.Action, query.Name = "list", ""
		got := engine.ProviderResources(query)
		if got.Code != "" || got.Category != query.Category || len(got.Items) != 1 {
			t.Fatalf("list: %+v", got)
		}
		return got.Items[0]
	}
	proxies, rules := list(proxy), list(rule)
	if proxies.Attempt == 0 || proxies.Attempt != rules.Attempt || proxies.RuleProviderCounts != nil || rules.ProxyProviderCounts != nil {
		t.Fatalf("expected overlapping attempts with separate fields: %+v %+v", proxies, rules)
	}
	cancel := proxy
	cancel.Action, cancel.Attempt = "cancel", proxies.Attempt
	if got := engine.ProviderResources(cancel); got.Code != "" || !got.Items[0].Paused {
		t.Fatalf("cancel proxy: %+v", got)
	}
	if got := <-proxyDone; got.Code != "RESOURCE_CANCELLED" || got.Category != "proxy" {
		t.Fatalf("proxy completion: %+v", got)
	}
	if current := list(rule); current.Attempt != rules.Attempt || current.Paused {
		t.Fatalf("proxy cancel reached rule: %+v", current)
	}
	pause.Store(false)
	if got := engine.Reload(1, 1, input); !got.Applied {
		t.Fatalf("reload: %+v", got)
	}
	unblock()
	if got := <-ruleDone; got.Code != "RESOURCE_RUN_CHANGED" || got.Category != "rule" || len(got.Items) != 0 {
		t.Fatalf("late rule adopted after reload: %+v", got)
	}
	if _, code := previousRule.RefreshManaged("", false); code != "RESOURCE_NOT_RUNNING" {
		t.Fatalf("retired rule after reload: %s", code)
	}
	cancel.Category = "rule"
	if got := engine.ProviderResources(cancel); got.Code != "RESOURCE_RUN_CHANGED" {
		t.Fatalf("cancel entered new revision: %+v", got)
	}
	replacedRule := tunnel.RuleProviders()["shared"].(*RP.RuleSetProvider)
	if got := engine.Stop(1); got.State != "stopped" {
		t.Fatalf("stop: %+v", got)
	}
	if _, code := replacedRule.RefreshManaged("", false); code != "RESOURCE_NOT_RUNNING" {
		t.Fatalf("retired rule after stop: %s", code)
	}
	if got := engine.StartProxy(2, input, options); got.State != "running" {
		t.Fatalf("restart: %+v", got)
	}
	defer engine.Stop(2)
	if got := engine.ProviderResources(cancel); got.Code != "RESOURCE_RUN_CHANGED" {
		t.Fatalf("cancel entered new generation: %+v", got)
	}
	rule.Generation = 2
	if current := list(rule); current.Attempt != 0 || current.Paused {
		t.Fatalf("old cancellation reached fresh rules: %+v", current)
	}
}
