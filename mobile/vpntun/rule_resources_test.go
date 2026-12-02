//go:build with_gvisor

package vpntun_test

import (
	"bytes"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/metacubex/mihomo/mobile/profile"
	"github.com/metacubex/mihomo/mobile/protection"
	"github.com/metacubex/mihomo/mobile/vpntun"
	RP "github.com/metacubex/mihomo/rules/provider"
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
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "traffic arrived for "+r.Host)
	}))
	defer target.Close()
	oldURL := strings.Replace(target.URL, "127.0.0.1", "old.example", 1)
	newURL := strings.Replace(target.URL, "127.0.0.1", "new.example", 1)
	input := []byte(fmt.Sprintf(`mode: rule
port: %d
hosts:
  old.example: 127.0.0.1
  new.example: 127.0.0.1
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
	root := profile.ReferencedFileRoot(home, "rules-fixture")
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "local-rules.txt"), []byte("file.example\n"), 0o600); err != nil {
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
	window := engine.ProviderResources(vpntun.ProviderResourceRequest{Category: "rule", RunIdentity: vpntun.RunIdentity{Generation: 1, ProfileRevision: 1, ConfigurationID: "rules-fixture"}, Action: "list", Window: vpntun.ProviderWindow{Offset: 1, Limit: 1}})
	if window.Code != "" || window.Total != 3 || len(window.Items) != 1 || window.Items[0].Name != "local" {
		t.Fatalf("one bounded row from the actual rule graph: %+v", window)
	}
	request := func(action, name string, attempt ...uint64) vpntun.ProviderResourceReceipt {
		query := vpntun.ProviderResourceRequest{Category: "rule", RunIdentity: vpntun.RunIdentity{Generation: 1, ProfileRevision: 1, ConfigurationID: "rules-fixture"}, Action: action, Name: name}
		if len(attempt) != 0 {
			query.Attempt = attempt[0]
		}
		return engine.ProviderResources(query)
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
	assertRejectedThroughHTTP(t, port, oldURL)
	queryProxy(t, "http", port, newURL, "traffic arrived for "+strings.TrimPrefix(newURL, "http://"))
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
	queryProxy(t, "http", port, oldURL, "traffic arrived for "+strings.TrimPrefix(oldURL, "http://"))
	assertRejectedThroughHTTP(t, port, newURL)

	mu.Lock()
	entered, release = make(chan struct{}), make(chan struct{})
	body, etag = "payload:\n  - late.example\n", "\"late\""
	mu.Unlock()
	done := make(chan vpntun.ProviderResourceReceipt, 1)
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

func assertRejectedThroughHTTP(t *testing.T, port *net.TCPAddr, target string) {
	t.Helper()
	proxy := &url.URL{Scheme: "http", Host: port.String()}
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true}, Timeout: 3 * time.Second}
	response, err := client.Get(target)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusBadGateway {
		t.Fatalf("request selected REJECT but HTTP status was %d", response.StatusCode)
	}
}

func TestRuleProviderMRSUsesNativeParserAndPreservesAcceptedFile(t *testing.T) {
	home := vpnTestHome(t)
	if home == "" {
		return
	}
	const identity = "mrs-fixture"
	root := profile.ReferencedFileRoot(home, identity)
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "resource.mrs")
	var mrs bytes.Buffer
	if err := RP.ConvertToMrs([]byte("first.example\n"), P.Domain, P.TextRule, &mrs); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, mrs.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	port, udp := mixedPortFixture(t)
	defer udp.Close()
	text := fmt.Sprintf(`mode: rule
port: %d
rule-providers:
  file-mrs:
    type: file
    behavior: domain
    format: mrs
    path: resource.mrs
rules: ['RULE-SET,file-mrs,REJECT', 'MATCH,DIRECT']
`, port.Port)
	publishTestNetwork(t, 1)
	var gate protection.Gate
	if gate.InstallDialerHook() != protection.Success {
		t.Fatal("install route hook")
	}
	engine := vpntun.NewEngine(&gate)
	t.Cleanup(func() { engine.Stop(1) })
	if result := engine.StartProxy(1, []byte(text), vpntun.ProxyOptions{Home: home, NetworkGeneration: 1, ConfigurationID: identity}); result.State != "running" {
		t.Fatalf("start: %+v", result)
	}
	request := vpntun.ProviderResourceRequest{Category: "rule", RunIdentity: vpntun.RunIdentity{Generation: 1, ProfileRevision: 1, ConfigurationID: identity}, Action: "update", Name: "file-mrs"}
	rule := tunnel.Rules()[0]
	matches := func(domain string) bool {
		match, target := rule.Match(&C.Metadata{Host: domain}, C.RuleMatchHelper{})
		return match && target == "REJECT"
	}
	if !matches("first.example") || matches("replacement.example") {
		t.Fatal("initial MRS did not match expected names")
	}
	write := func(data []byte) {
		t.Helper()
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write([]byte("invalid MRS"))
	retryRuleOperation(t, engine, request, "RESOURCE_INVALID")
	if !matches("first.example") {
		t.Fatal("invalid MRS replaced accepted strategy")
	}
	mrs.Reset()
	if err := RP.ConvertToMrs([]byte("replacement.example\n"), P.Domain, P.TextRule, &mrs); err != nil {
		t.Fatal(err)
	}
	write(mrs.Bytes())
	retryRuleOperation(t, engine, request, "")
	if !matches("replacement.example") || matches("first.example") {
		t.Fatal("replacement MRS was not used by the same live RuleSet")
	}
	write([]byte("corrupted source after valid adoption"))
	if applied := engine.Reload(1, 1, []byte(text)); !applied.Applied || !matches("replacement.example") {
		t.Fatalf("reopening an unreadable replacement erased adopted MRS: %+v", applied)
	}
}

func TestLiveRuleProviderReadsOnlyTheSelectedConfigurationsReferencedFile(t *testing.T) {
	home := vpnTestHome(t)
	if home == "" {
		return
	}
	const first = "configuration-refs-first"
	const second = "configuration-refs-second"
	const relative = "owned/rules.txt"
	write := func(root, domain string) {
		t.Helper()
		file := filepath.Join(root, filepath.FromSlash(relative))
		if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(domain+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(home, "legacy.example")
	write(profile.ReferencedFileRoot(home, first), "first.example")
	write(profile.ReferencedFileRoot(home, second), "second.example")
	address, udp := mixedPortFixture(t)
	defer udp.Close()
	input := []byte(fmt.Sprintf(`mode: rule
port: %d
rule-providers:
  file:
    type: file
    behavior: domain
    format: text
    path: ./%s
rules: ['RULE-SET,file,REJECT', 'MATCH,DIRECT']
`, address.Port, relative))
	var gate protection.Gate
	if gate.InstallDialerHook() != protection.Success {
		t.Fatal("install route hook")
	}
	publishTestNetwork(t, 1)
	engine := vpntun.NewEngine(&gate)
	for index, id := range []string{first, second} {
		generation := uint64(index + 1)
		if receipt := engine.StartProxy(generation, input, vpntun.ProxyOptions{Home: home, NetworkGeneration: 1, ConfigurationID: id}); receipt.State != "running" {
			t.Fatalf("start: %+v", receipt)
		}
		defer engine.Stop(generation)
		for nameIndex, domain := range []string{"first.example", "second.example", "legacy.example"} {
			match, target := tunnel.Rules()[0].Match(&C.Metadata{Host: domain}, C.RuleMatchHelper{})
			if (match && target == "REJECT") != (index == nameIndex) {
				t.Fatalf("profile %d picked the wrong saved rule file for %s", index, domain)
			}
		}
		if stopped := engine.Stop(generation); stopped.State != "stopped" {
			t.Fatalf("stop: %+v", stopped)
		}
	}
}

func retryRuleOperation(t *testing.T, engine *vpntun.Engine, request vpntun.ProviderResourceRequest, code string) {
	t.Helper()
	for retries := 0; retries < 20; retries++ {
		reply := engine.ProviderResources(request)
		if reply.Code != "RESOURCE_BUSY" {
			if reply.Code != code {
				t.Fatalf("unexpected rule operation: %+v, want %s", reply, code)
			}
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("file watcher did not yield to manual matching")
}

func TestRuleProviderDowngradeConsentAndAbortFollowExactSourceAcrossRebuild(t *testing.T) {
	home := vpnTestHome(t)
	if home == "" {
		return
	}
	var cleartext, secureCalls atomic.Int64
	var path atomic.Value
	path.Store("/original")
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		cleartext.Add(1)
		fmt.Fprintf(w, "%s.example\n", strings.TrimPrefix(request.URL.Path, "/"))
	}))
	defer receiver.Close()
	secure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		secureCalls.Add(1)
		http.Redirect(w, request, receiver.URL+path.Load().(string), http.StatusFound)
	}))
	defer secure.Close()
	port, udp := mixedPortFixture(t)
	defer udp.Close()
	certificate := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: secure.Certificate().Raw})
	raw := fmt.Sprintf(`mode: rule
port: %d
tls:
  custom-certifactes:
    - |
%s
rule-providers:
  source:
    type: http
    behavior: domain
    format: text
    url: %s
rules: ['RULE-SET,source,REJECT', 'MATCH,DIRECT']
`, port.Port, "        "+strings.ReplaceAll(strings.TrimSpace(string(certificate)), "\n", "\n        "), secure.URL)
	var gate protection.Gate
	if gate.InstallDialerHook() != protection.Success {
		t.Fatal("install route hook")
	}
	engine := vpntun.NewEngine(&gate)
	const identity = "https-fixture"
	start := func(generation uint64) {
		t.Helper()
		publishTestNetwork(t, generation)
		t.Cleanup(func() { engine.Stop(generation) })
		if result := engine.StartProxy(generation, []byte(raw), vpntun.ProxyOptions{Home: home, NetworkGeneration: generation, ConfigurationID: identity}); result.State != "running" {
			t.Fatalf("start: %+v", result)
		}
	}
	start(1)
	request := vpntun.ProviderResourceRequest{Category: "rule", RunIdentity: vpntun.RunIdentity{Generation: 1, ProfileRevision: 1, ConfigurationID: identity}, Action: "list"}
	list := engine.ProviderResources(request)
	if list.Code != "" || len(list.Items) != 1 || list.Items[0].Code != "RESOURCE_HTTPS_DOWNGRADE" || cleartext.Load() != 0 || secureCalls.Load() != 1 {
		t.Fatalf("initial redirect must stop before plaintext: %+v, requests %d/%d", list, secureCalls.Load(), cleartext.Load())
	}
	confirm := request
	confirm.Name, confirm.Action, confirm.Challenge, confirm.Remember = "source", "confirm", list.Items[0].Challenge, true
	if receipt := engine.ProviderResources(confirm); receipt.Code != "" || cleartext.Load() != 1 {
		t.Fatalf("explicit consent: %+v, cleartext %d", receipt, cleartext.Load())
	}
	update := request
	update.Name, update.Action = "source", "update"
	if receipt := engine.ProviderResources(update); receipt.Code != "" || cleartext.Load() != 2 {
		t.Fatalf("remembered consent: %+v, cleartext %d", receipt, cleartext.Load())
	}
	path.Store("/different")
	changed := engine.ProviderResources(update)
	if changed.Code != "RESOURCE_HTTPS_DOWNGRADE" || changed.Items[0].Challenge == confirm.Challenge || cleartext.Load() != 2 {
		t.Fatalf("changed HTTP destination reused a grant: %+v", changed)
	}
	abort := update
	abort.Action, abort.Challenge = "abort", changed.Items[0].Challenge
	if receipt := engine.ProviderResources(abort); receipt.Code != "" || !receipt.Items[0].Paused {
		t.Fatalf("explicit abort: %+v", receipt)
	}
	engine.Stop(1)
	start(2)
	request.Generation = 2
	list = engine.ProviderResources(request)
	if list.Code != "" || !list.Items[0].Paused || list.Items[0].RuleCount != 1 || cleartext.Load() != 2 {
		t.Fatalf("rebuilt source lost last accepted content or pause: %+v", list)
	}
}

func TestRuleProviderRetriesARealFailureAndRetiresLateResultsOnReload(t *testing.T) {
	home := vpnTestHome(t)
	if home == "" {
		return
	}
	var calls atomic.Int64
	active := make(chan struct{})
	release := make(chan struct{})
	var unblock sync.Once
	original := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		switch calls.Add(1) {
		case 1:
			w.WriteHeader(http.StatusServiceUnavailable)
		case 2:
			fmt.Fprintln(w, "first.example")
		default:
			close(active)
			<-release
			fmt.Fprintln(w, "obsolete.example")
		}
	}))
	defer original.Close()
	defer unblock.Do(func() { close(release) })
	replacement := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintln(w, "second.example")
	}))
	defer replacement.Close()
	port, udp := mixedPortFixture(t)
	defer udp.Close()
	makeInput := func(address string, interval int) []byte {
		return []byte(fmt.Sprintf(`mode: rule
port: %d
rule-providers:
  remote:
    type: http
    behavior: domain
    format: text
    url: %s
    interval: %d
rules: ['RULE-SET,remote,REJECT', 'MATCH,DIRECT']
`, port.Port, address, interval))
	}
	publishTestNetwork(t, 1)
	var gate protection.Gate
	if gate.InstallDialerHook() != protection.Success {
		t.Fatal("install route hook")
	}
	engine := vpntun.NewEngine(&gate)
	t.Cleanup(func() { engine.Stop(1) })
	const identity = "reload-rule-fixture"
	options := vpntun.ProxyOptions{Home: home, NetworkGeneration: 1, ConfigurationID: identity}
	if started := engine.StartProxy(1, makeInput(original.URL, 4), options); started.State != "running" {
		t.Fatalf("start: %+v", started)
	}
	item := func(revision uint64) vpntun.ProviderResourceItem {
		t.Helper()
		list := engine.ProviderResources(vpntun.ProviderResourceRequest{Category: "rule", RunIdentity: vpntun.RunIdentity{Generation: 1, ProfileRevision: revision, ConfigurationID: identity}, Action: "list"})
		if list.Code != "" || len(list.Items) != 1 {
			t.Fatalf("list revision %d: %+v", revision, list)
		}
		return list.Items[0]
	}
	failed := item(1)
	if failed.State != "failed" || failed.Paused || failed.RetryAt-failed.CheckedAt != 4000 || calls.Load() != 1 {
		t.Fatalf("ordinary error did not schedule a real retry: %+v", failed)
	}
	deadline := time.Now().Add(6 * time.Second)
	for item(1).State != "updated" && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if calls.Load() != 2 || item(1).State != "updated" {
		t.Fatalf("automatic retry did not adopt: %+v (%d requests)", item(1), calls.Load())
	}
	request := vpntun.ProviderResourceRequest{Category: "rule", RunIdentity: vpntun.RunIdentity{Generation: 1, ProfileRevision: 1, ConfigurationID: identity}, Action: "update", Name: "remote"}
	late := make(chan vpntun.ProviderResourceReceipt, 1)
	go func() { late <- engine.ProviderResources(request) }()
	select {
	case <-active:
	case <-time.After(2 * time.Second):
		t.Fatal("late transfer never started")
	}
	if applied := engine.Reload(1, 1, makeInput(replacement.URL, 0)); !applied.Applied || applied.ProfileRevision != 2 {
		t.Fatalf("reload: %+v", applied)
	}
	unblock.Do(func() { close(release) })
	if reply := <-late; reply.Code != "RESOURCE_RUN_CHANGED" || len(reply.Items) != 0 {
		t.Fatalf("old source returned new authority: %+v", reply)
	}
	matches := func(domain string) bool {
		matched, _ := tunnel.Rules()[0].Match(&C.Metadata{Host: domain}, C.RuleMatchHelper{})
		return matched
	}
	if !matches("second.example") || matches("obsolete.example") {
		t.Fatal("late body changed new active provider")
	}
	if applied := engine.Reload(1, 2, makeInput(original.URL, 4)); !applied.Applied {
		t.Fatalf("return to original source failed: %+v", applied)
	}
	if !matches("first.example") || matches("obsolete.example") || calls.Load() != 3 {
		t.Fatal("late body mutated the original durable cache")
	}
}
