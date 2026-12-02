//go:build with_gvisor

package vpntun_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/metacubex/mihomo/component/age"
	"github.com/metacubex/mihomo/mobile/ageinput"
	"github.com/metacubex/mihomo/mobile/profile"
	"github.com/metacubex/mihomo/mobile/protection"
	"github.com/metacubex/mihomo/mobile/vpntun"
)

func TestLiveProxyProvidersAdoptOnlyUsableListsAndPreserveNameChoice(t *testing.T) {
	home := vpnTestHome(t)
	if home == "" {
		return
	}
	var gate protection.Gate
	if status := gate.InstallDialerHook(); status != protection.Success {
		t.Fatalf("install hook: %d", status)
	}
	publishTestNetwork(t, 1)
	engine := vpntun.NewEngine(&gate)
	if !engine.InstallNodePreferences(&nodeStore{profiles: make(map[string]map[string]string)}) {
		t.Fatal("install node preferences")
	}
	entry, udp := mixedPortFixture(t)
	_ = udp.Close()
	target, reached := httpOutboundTarget(t)
	oldPort, oldEndpoint := httpOutboundPeer(t, target.Listener.Addr().String())
	newPort, newEndpoint := httpOutboundPeer(t, target.Listener.Addr().String())
	proxyList := func(name string, port int) string {
		return fmt.Sprintf("proxies:\n  - {name: %s, type: http, server: 127.0.0.1, port: %d}\n", name, port)
	}
	var published atomic.Pointer[struct{ tag, body string }]
	publish := func(tag, body string) { published.Store(&struct{ tag, body string }{tag, body}) }
	publish("old", proxyList("picked", oldPort))
	var requests, validators, changedSource atomic.Int32
	feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		candidate := published.Load()
		if r.URL.Path == "/new" {
			changedSource.Add(1)
			if r.Header.Get("If-None-Match") != "" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
		}
		if r.Header.Get("If-None-Match") == candidate.tag {
			validators.Add(1)
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", candidate.tag)
		_, _ = fmt.Fprint(w, candidate.body)
	}))
	defer feed.Close()
	const configurationID = "provider-profile"
	file := filepath.Join(profile.ReferencedFileRoot(home, configurationID), "nested", "list.yaml")
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		t.Fatal(err)
	}
	writeFile := func(input string) {
		t.Helper()
		if err := os.WriteFile(file, []byte(input), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeFile("proxies: [{name: from-file, type: direct}]\n")
	raw := fmt.Sprintf(`mixed-port: %d
proxy-providers:
  remote:
    type: http
    url: %s/old
    proxy: DIRECT
  local:
    type: file
    path: nested/list.yaml
  constant:
    type: inline
    payload: [{name: in-profile, type: direct}]
proxy-groups:
  - {name: Pick, type: select, proxies: [DIRECT], use: [remote]}
rules: ['MATCH,Pick']
`, entry.Port, feed.URL)
	options := vpntun.ProxyOptions{Home: home, NetworkGeneration: 1, ConfigurationID: configurationID}
	if started := engine.StartProxy(1, []byte(raw), options); started.State != "running" {
		t.Fatalf("start: %+v", started)
	}
	defer engine.Stop(1)
	request := vpntun.ProviderResourceRequest{Category: "proxy", RunIdentity: vpntun.RunIdentity{Generation: 1, ProfileRevision: 1, ConfigurationID: configurationID}, Action: "list"}
	list := func() map[string]vpntun.ProviderResourceItem {
		t.Helper()
		result := engine.ProviderResources(request)
		if result.Category != "proxy" || result.Code != "" || len(result.Items) != 3 {
			t.Fatalf("list: %+v", result)
		}
		items := make(map[string]vpntun.ProviderResourceItem, len(result.Items))
		for _, item := range result.Items {
			items[item.Name] = item
		}
		return items
	}
	update := func(name string, expected string) vpntun.ProviderResourceItem {
		t.Helper()
		update := request
		update.Action, update.Name = "update", name
		result := engine.ProviderResources(update)
		if result.Code != expected || len(result.Items) != 1 {
			t.Fatalf("update %s: %+v", name, result)
		}
		return result.Items[0]
	}
	initial := list()
	if initial["remote"].State != "updated" || initial["local"].ProxyCount != 1 ||
		initial["constant"].State != "inline" || requests.Load() != 1 {
		t.Fatalf("independent HTTP, File, Inline initial results: %+v", initial)
	}
	immutable := update("constant", "RESOURCE_IMMUTABLE")
	if immutable.Version != initial["constant"].Version {
		t.Fatalf("inline update mutated members: %+v", immutable)
	}
	nodes := vpntun.NodeRequest{RunIdentity: vpntun.RunIdentity{Generation: 1, ProfileRevision: 1, ConfigurationID: configurationID}, Action: "query"}
	groups := engine.Nodes(nodes)
	if groups.Code != "" || len(groups.Groups) != 1 {
		t.Fatalf("nodes before select: %+v", groups)
	}
	pick := nodes
	pick.Action, pick.Group, pick.Member, pick.Revision = "select", "Pick", "picked", groups.Groups[0].Revision
	if selected := engine.Nodes(pick); !selected.Selected || selected.Persistence != "saved" {
		t.Fatalf("select actual remote proxy: %+v", selected)
	}
	queryProxy(t, "http", entry, target.URL+"/old", "received /old")
	if oldEndpoint.Load() != 1 {
		t.Fatal("selected member did not connect through the old proxy endpoint")
	}
	old := initial["remote"]
	unchanged := update("remote", "")
	if unchanged.State != "unchanged" || unchanged.UpdatedAt != old.UpdatedAt || unchanged.Version != old.Version || validators.Load() != 1 {
		t.Fatalf("304 altered the accepted provider: %+v to %+v", old, unchanged)
	}
	publish("invalid", "proxies: []\n")
	writeFile("proxies: []\n")
	for _, name := range []string{"remote", "local"} {
		failed := update(name, "RESOURCE_INVALID")
		if failed.State != "failed" || failed.ProxyCount != 1 || failed.UpdatedAt != initial[name].UpdatedAt {
			t.Fatalf("invalid %s replaced the accepted list: %+v", name, failed)
		}
	}
	queryProxy(t, "http", entry, target.URL+"/retained", "received /retained")
	if oldEndpoint.Load() != 2 {
		t.Fatal("invalid replacement broke forwarding through the accepted endpoint")
	}
	publish("renamed", proxyList("renamed", newPort))
	if result := update("remote", ""); result.State != "updated" || result.Version == old.Version {
		t.Fatalf("renamed list not adopted: %+v", result)
	}
	if live := engine.Nodes(nodes); live.Code != "" || live.Groups[0].Now != "DIRECT" || live.Groups[0].Revision == groups.Groups[0].Revision {
		t.Fatalf("live core did not fall back after member removal: %+v", live)
	}
	queryProxy(t, "http", entry, target.URL+"/fallback", "received /fallback")
	if newEndpoint.Load() != 0 || oldEndpoint.Load() != 2 {
		t.Fatal("fallback contacted a provider endpoint")
	}
	publish("new", proxyList("picked", newPort))
	writeFile("proxies: [{name: another-file, type: direct}, {name: second-file, type: direct}]\n")
	if updated := update("local", ""); updated.ProxyCount != 2 || updated.State != "updated" {
		t.Fatalf("File replacement not adopted: %+v", updated)
	}
	update("remote", "")
	if live := engine.Nodes(nodes); live.Code != "" || live.Groups[0].Now != "picked" {
		t.Fatalf("returning name did not restore the same-run choice: %+v", live)
	}
	queryProxy(t, "http", entry, target.URL+"/new", "received /new")
	if newEndpoint.Load() != 1 || reached.Load() != 4 {
		t.Fatal("request did not use the replacement endpoint")
	}
	if stopped := engine.Stop(1); stopped.State != "stopped" {
		t.Fatalf("stop: %+v", stopped)
	}
	requestsBeforeStart := requests.Load()
	writeFile("proxies: []\n")
	if started := engine.StartProxy(2, []byte(raw), options); started.State != "running" {
		t.Fatalf("restart: %+v", started)
	}
	defer engine.Stop(2)
	request.Generation = 2
	cached := list()
	if cached["remote"].State != "cached" || cached["local"].ProxyCount != 2 || requests.Load() != requestsBeforeStart {
		t.Fatalf("accepted cache did not survive the restart: %+v (%d requests)", cached, requests.Load())
	}
	queryProxy(t, "http", entry, target.URL+"/cached", "received /cached")
	if newEndpoint.Load() != 2 {
		t.Fatal("restored choice did not use the cached replacement")
	}
	alternate := strings.Replace(raw, feed.URL+"/old", feed.URL+"/new", 1)
	if reloaded := engine.Reload(2, 1, []byte(alternate)); !reloaded.Applied {
		t.Fatalf("change source: %+v", reloaded)
	}
	if stale := engine.ProviderResources(request); stale.Code != "RESOURCE_RUN_CHANGED" || len(stale.Items) != 0 {
		t.Fatalf("old revision accessed the replacement: %+v", stale)
	}
	request.ProfileRevision = 2
	if next := list()["remote"]; next.State != "updated" || changedSource.Load() != 1 {
		t.Fatalf("new declaration reused old cache or validator: %+v", next)
	}
}

func TestLiveProxyProviderDoesNotBorrowAnUnrelatedAgeKey(t *testing.T) {
	home := vpnTestHome(t)
	if home == "" {
		return
	}
	key := ageinput.Key("generate-x25519", "")
	if key.Code != "" {
		t.Fatal("generate scoped resource key")
	}
	cipher, err := age.EncryptBytes([]byte("proxies: [{name: unlocked, type: direct}]\n"), key.PublicKeys[0])
	if err != nil {
		t.Fatal(err)
	}
	age.SetGlobalSecretKeys(key.SecretKey)
	defer age.SetGlobalSecretKeys()
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(cipher) }))
	defer source.Close()
	var gate protection.Gate
	if gate.InstallDialerHook() != protection.Success {
		t.Fatal("install protection")
	}
	publishTestNetwork(t, 1)
	engine := vpntun.NewEngine(&gate)
	entry, udp := mixedPortFixture(t)
	_ = udp.Close()
	raw := []byte(fmt.Sprintf(`mixed-port: %d
proxy-providers:
  scoped: {type: http, url: %q, proxy: DIRECT, age-secret-key: %q}
  unrelated: {type: http, url: %q, proxy: DIRECT}
rules: ['MATCH,DIRECT']
`, entry.Port, source.URL, key.SecretKey, source.URL))
	options := vpntun.ProxyOptions{Home: home, NetworkGeneration: 1, ConfigurationID: "provider-keys"}
	if state := engine.StartProxy(1, raw, options); state.State != "running" {
		t.Fatalf("start: %s/%s", state.State, state.Code)
	}
	defer engine.Stop(1)
	receipt := engine.ProviderResources(vpntun.ProviderResourceRequest{Category: "proxy",
		RunIdentity: vpntun.RunIdentity{Generation: 1, ProfileRevision: 1, ConfigurationID: "provider-keys"}, Action: "list",
	})
	if receipt.Code != "" || len(receipt.Items) != 2 || receipt.Items[0].Name != "scoped" ||
		receipt.Items[0].ProxyCount != 1 || receipt.Items[1].Name != "unrelated" || receipt.Items[1].ProxyCount != 0 ||
		receipt.Items[1].Code != "RESOURCE_INVALID" {
		t.Fatalf("provider decryption escaped declared ownership: %+v", receipt)
	}
}
