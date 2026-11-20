//go:build with_gvisor

package vpntun_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/mobile/profile"
	"github.com/metacubex/mihomo/mobile/protection"
	"github.com/metacubex/mihomo/mobile/vpntun"
	"github.com/metacubex/mihomo/tunnel"
)

func TestActiveRuleProviderUsesAcceptedBytesAndRealRuleSet(t *testing.T) {
	home := vpnTestHome(t)
	if home == "" {
		return
	}
	var mu sync.Mutex
	body, etag, received := "payload:\n  - old.example\n", "\"old\"", ""
	status := http.StatusOK
	var entered, release chan struct{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		content, tag, response, started, finish := body, etag, status, entered, release
		received = r.Header.Get("If-None-Match")
		mu.Unlock()
		if started != nil {
			close(started)
			<-finish
		}
		if response == http.StatusOK && r.Header.Get("If-None-Match") == tag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", tag)
		w.WriteHeader(response)
		fmt.Fprint(w, content)
	}))
	defer server.Close()

	port, udp := mixedPortFixture(t)
	defer udp.Close()
	input := []byte(fmt.Sprintf(`mode: rule
port: %d
rule-providers:
  remote:
    type: http
    behavior: domain
    url: %s
    interval: 900
  local:
    type: file
    behavior: domain
    format: text
    path: local-rules.txt
  fixed:
    type: inline
    behavior: domain
    payload: [inline.example]
rules: ['RULE-SET,remote,REJECT', 'RULE-SET,local,REJECT', 'RULE-SET,fixed,REJECT', 'MATCH,DIRECT']
`, port.Port, server.URL))
	if err := os.WriteFile(filepath.Join(home, "local-rules.txt"), []byte("file.example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	raw, err := profile.DecodeRuntime(input)
	if err != nil || profile.ParseDeferral(raw) != "" {
		t.Fatalf("ordinary rule declarations must pass scoped preparation: %v", err)
	}
	publishTestNetwork(t, 1)
	var gate protection.Gate
	if gate.InstallDialerHook() != protection.Success {
		t.Fatal("install route hook")
	}
	engine := vpntun.NewEngine(&gate)
	t.Cleanup(func() { engine.Stop(1) })
	if result := engine.StartProxy(1, input, vpntun.ProxyOptions{Home: home, NetworkGeneration: 1, ConfigurationID: "rules-fixture"}); result.State != "running" {
		t.Fatalf("start: %+v", result)
	}
	request := func(action, name string, attempt ...uint64) vpntun.RuleResourceReceipt {
		query := vpntun.RuleResourceRequest{Generation: 1, ProfileRevision: 1, ConfigurationID: "rules-fixture", Action: action, Name: name}
		if len(attempt) != 0 {
			query.Attempt = attempt[0]
		}
		return engine.RuleResources(query)
	}
	assertRoute := func(domain, want string) {
		t.Helper()
		for _, rule := range tunnel.Rules() {
			if matched, target := rule.Match(&C.Metadata{Host: domain}, C.RuleMatchHelper{}); matched {
				if target != want {
					t.Fatalf("route for %s: got %s, want %s", domain, target, want)
				}
				return
			}
		}
		t.Fatalf("no route for %s", domain)
	}
	list := request("list", "")
	if list.Code != "" || len(list.Items) != 3 || list.Items[0].Name != "fixed" || list.Items[0].Vehicle != "Inline" {
		t.Fatalf("actual provider list: %+v", list)
	}
	assertRoute("old.example", "REJECT")
	assertRoute("file.example", "REJECT")
	assertRoute("inline.example", "REJECT")
	if unchanged := request("update", "remote"); unchanged.Code != "" || unchanged.Items[0].State != "unchanged" {
		t.Fatalf("conditional validation: %+v", unchanged)
	}
	mu.Lock()
	if received != "\"old\"" {
		t.Errorf("conditional request used %q", received)
	}
	body, etag = "not-a-provider: true", "\"invalid\""
	mu.Unlock()
	if failed := request("update", "remote"); failed.Code != "RESOURCE_INVALID" || failed.Items[0].RetryAt == 0 || failed.Items[0].Paused {
		t.Fatalf("failed refresh must keep its retry plan: %+v", failed)
	}
	assertRoute("old.example", "REJECT")
	mu.Lock()
	body, etag = "payload:\n  - [bad, rule]\n  - new.example\n", "\"new\""
	mu.Unlock()
	if applied := request("update", "remote"); applied.Code != "" || applied.Items[0].State != "updated" {
		t.Fatalf("partially valid input must use Mihomo parsing: %+v", applied)
	}
	mu.Lock()
	if received != "\"old\"" {
		t.Errorf("rejected input changed ETag to %q", received)
	}
	mu.Unlock()
	assertRoute("old.example", "DIRECT")
	assertRoute("new.example", "REJECT")

	mu.Lock()
	entered, release = make(chan struct{}), make(chan struct{})
	body, etag = "payload:\n  - late.example\n", "\"late\""
	mu.Unlock()
	done := make(chan vpntun.RuleResourceReceipt, 1)
	go func() { done <- request("update", "remote") }()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		close(release)
		t.Fatal("the real transfer did not start")
	}
	active := request("list", "").Items[2].Attempt
	cancelled := request("cancel", "remote", active)
	close(release)
	if cancelled.Code != "" || !cancelled.Items[0].Paused {
		t.Fatalf("cancel must pause this item: %+v", cancelled)
	}
	if late := <-done; late.Code != "RESOURCE_CANCELLED" {
		t.Fatalf("cancelled transfer settled as %+v", late)
	}
	assertRoute("new.example", "REJECT")
	assertRoute("late.example", "DIRECT")
	if local := request("update", "local"); local.Code != "" || local.Items[0].Paused {
		t.Fatalf("cancel reached an unrelated file item: %+v", local)
	}
	mu.Lock()
	entered = nil
	status = http.StatusServiceUnavailable
	mu.Unlock()
	if failed := request("update", "remote"); failed.Code != "RESOURCE_DOWNLOAD_FAILED" || !failed.Items[0].Paused {
		t.Fatalf("failed manual resume must leave the item paused: %+v", failed)
	}
	mu.Lock()
	status = http.StatusOK
	body, etag = "", "\"empty\""
	mu.Unlock()
	if empty := request("update", "remote"); empty.Code != "" || empty.Items[0].Paused || empty.Items[0].RuleCount != 0 {
		t.Fatalf("accepted empty list must resume and remove old matches: %+v", empty)
	}
	assertRoute("new.example", "DIRECT")
}
