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

func TestFirstProviderPublicationRestoresPendingSelections(t *testing.T) {
	home := vpnTestHome(t)
	if home == "" {
		return
	}
	var gate protection.Gate
	if gate.InstallDialerHook() != protection.Success {
		t.Fatal("install dialer hook")
	}
	publishTestNetwork(t, 1)
	engine := vpntun.NewEngine(&gate)
	const configID = "delayed-provider"
	store := &nodeStore{profiles: map[string]map[string]string{configID: {
		"Late": "saved", "Override": "saved", "Keep": "saved", "Gone": "removed",
	}}}
	if !engine.InstallNodePreferences(store) {
		t.Fatal("install preferences")
	}
	target, _ := httpOutboundTarget(t)
	port, reached := httpOutboundPeer(t, target.Listener.Addr().String())
	var ready atomic.Bool
	var hold atomic.Bool
	entered, release := make(chan struct{}), make(chan struct{})
	allowReply := sync.OnceFunc(func() { close(release) })
	feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/retiring" && hold.Load() {
			close(entered)
			<-release
		} else if !ready.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		fmt.Fprintf(w, "proxies: [{name: saved, type: http, server: 127.0.0.1, port: %d}]", port)
	}))
	defer feed.Close()
	defer allowReply()
	entry, udp := mixedPortFixture(t)
	udp.Close()
	raw := fmt.Sprintf("mixed-port: %d\nproxy-providers:\n  remote: {type: http, proxy: DIRECT, url: %s}\nproxy-groups:\n", entry.Port, feed.URL)
	for _, name := range []string{"Late", "Override", "Keep", "Gone"} {
		raw += fmt.Sprintf("  - {name: %s, type: select, proxies: [DIRECT, REJECT], default-selected: REJECT, use: [remote]}\n", name)
	}
	raw += "rules: ['MATCH,Late']\n"
	options := vpntun.ProxyOptions{Home: home, NetworkGeneration: 1, ConfigurationID: configID}
	if s := engine.StartProxy(1, []byte(raw), options); s.State != "running" {
		t.Fatalf("start: %+v", s)
	}
	defer engine.Stop(1)
	req := vpntun.NodeRequest{Action: "query", RunIdentity: vpntun.RunIdentity{Generation: 1, ProfileRevision: 1, ConfigurationID: configID}}
	before := engine.Nodes(req)
	if before.Code != "" || before.Persistence != "restore-pending" || len(before.Groups) != 4 {
		t.Fatalf("pending: %+v", before)
	}
	for _, group := range before.Groups {
		if group.Now != "REJECT" {
			t.Fatalf("configured default while waiting: %+v", group)
		}
		if group.Name == "Late" || group.Name == "Gone" {
			continue
		}
		pick := req
		pick.Action, pick.Group, pick.Revision, pick.Member = "select", group.Name, group.Revision, "DIRECT"
		if group.Name == "Keep" {
			pick.Member = "REJECT"
		}
		if r := engine.Nodes(pick); r.Code != "" || !r.Selected {
			t.Fatalf("select: %+v", r)
		}
	}
	ready.Store(true)
	update := vpntun.ProviderResourceRequest{Category: "proxy", Action: "update", Name: "remote", RunIdentity: vpntun.RunIdentity{Generation: 1, ProfileRevision: 1, ConfigurationID: configID}}
	if r := engine.ProviderResources(update); r.Code != "" || len(r.Items) != 1 || r.Items[0].State != "updated" {
		t.Fatalf("provider update: %+v", r)
	}
	// The first actual connection must use the saved member even if no nodes
	// query has been made since the provider published its list.
	queryProxy(t, "http", entry, target.URL+"/late", "received /late")
	if reached.Load() != 1 {
		t.Fatal("first request missed the restored provider")
	}
	after := engine.Nodes(req)
	want := map[string]string{"Late": "saved", "Override": "DIRECT", "Keep": "REJECT"}
	if after.Code != "" || after.Persistence == "restore-pending" {
		t.Fatalf("restored: %+v", after)
	}
	for _, group := range after.Groups {
		if group.Name == "Gone" {
			if _, saved := store.profiles[configID]["Gone"]; saved || group.Now != "REJECT" {
				t.Fatal("ready provider kept a permanently missing choice")
			}
			continue
		}
		if group.Now != want[group.Name] || store.profiles[configID][group.Name] != want[group.Name] {
			t.Fatalf("%s selected=%s stored=%s want=%s", group.Name, group.Now, store.profiles[configID][group.Name], want[group.Name])
		}
	}

	// Leave an actual HTTP update in flight across a profile reload. Its
	// eventual response must not restore the previous graph or preference.
	ready.Store(false)
	if r := engine.Reload(1, 1, []byte(strings.Replace(raw, feed.URL, feed.URL+"/retiring", 1))); !r.Applied {
		t.Fatalf("install retiring graph: %+v", r)
	}
	req.ProfileRevision = 2
	if r := engine.Nodes(req); r.Persistence != "restore-pending" {
		t.Fatalf("retiring graph did not retain a pending choice: %+v", r)
	}
	hold.Store(true)
	update.ProfileRevision = 2
	done := make(chan vpntun.ProviderResourceReceipt, 1)
	go func() { done <- engine.ProviderResources(update) }()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("old provider request did not reach the local origin")
	}
	replacement := fmt.Sprintf("mixed-port: %d\nproxy-groups: [{name: Late, type: select, proxies: [DIRECT, REJECT]}]\nrules: ['MATCH,Late']\n", entry.Port)
	if r := engine.Reload(1, 2, []byte(replacement)); !r.Applied {
		t.Fatalf("retire provider graph: %+v", r)
	}
	req.ProfileRevision = 3
	dir := engine.Nodes(req)
	if dir.Code != "" || len(dir.Groups) != 1 {
		t.Fatalf("replacement groups: %+v", dir)
	}
	pick := req
	pick.Action, pick.Group, pick.Member, pick.Revision = "select", "Late", "REJECT", dir.Groups[0].Revision
	if r := engine.Nodes(pick); r.Code != "" || r.Persistence != "saved" {
		t.Fatalf("new selection: %+v", r)
	}
	allowReply()
	select {
	case r := <-done:
		if r.Code != "RESOURCE_RUN_CHANGED" && r.Code != "RESOURCE_CANCELLED" {
			t.Fatalf("old provider: %+v", r)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("retired update did not settle")
	}
	if latest := engine.Nodes(req); latest.Groups[0].Now != "REJECT" || store.profiles[configID]["Late"] != "REJECT" {
		t.Fatalf("retired update displaced a new choice: %+v", latest)
	}
}
