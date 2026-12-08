package profile_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/metacubex/mihomo/config"
	"github.com/metacubex/mihomo/mobile/profile"
)

func TestPreviewSavedNodesReadsOnlySameProfileCopies(t *testing.T) {
	input := []byte(`proxies: [{name: Local, type: http, server: private.example, port: 8080}]
proxy-groups:
  - {name: Pick, type: select, proxies: [Local, DIRECT, Unknown, Auto, From cache], use: [Cached, Missing]}
  - {name: Auto, type: url-test, proxies: [DIRECT]}
  - {name: All providers, type: select, include-all-providers: true}
  - {name: All, type: select, include-all: true}
proxy-providers:
  Cached: {type: http, url: 'https://127.0.0.1:1/current'}
  Missing: {type: http, url: 'https://127.0.0.1:1/missing'}
  File: {type: file, path: ./nested/provider.yaml}
  Escape: {type: file, path: ../outside.yaml}
  Inline:
    type: inline
    payload: [{name: Inline node, type: http}]
`)
	home := t.TempDir()
	scope := profile.MaterialScope{RuntimeHome: home, ConfigurationID: "chosen"}
	raw, err := config.UnmarshalManagedConfig(input)
	if err != nil {
		t.Fatal(err)
	}
	writePreviewFile(t, filepath.Join(profile.ReferencedFileRoot(home, scope.ConfigurationID), "nested", "provider.yaml"),
		[]byte("proxies: [{name: From file, type: direct}]\n"))
	writePreviewFile(t, filepath.Join(filepath.Dir(profile.ReferencedFileRoot(home, scope.ConfigurationID)), "outside.yaml"),
		[]byte("proxies: [{name: Outside, type: direct}]\n"))
	writePreviewCache(t, home, scope.ConfigurationID, "Cached", raw.ProxyProvider["Cached"], "From cache")
	writePreviewCache(t, home, "another", "Missing", raw.ProxyProvider["Missing"], "Wrong profile")
	writePreviewCache(t, home, scope.ConfigurationID, "Missing", map[string]any{"type": "http", "url": "https://127.0.0.1:1/old"}, "Old source")

	view, err := profile.PreviewSavedNodes(input, scope)
	if err != nil {
		t.Fatal(err)
	}
	sources := []string{"Cached", "Escape", "File", "Inline", "Missing"}
	if !view.StoreSelected || !reflect.DeepEqual(view.Nodes, []string{"Local"}) || !reflect.DeepEqual(view.Groups, []profile.SavedGroup{
		{Name: "Pick", Type: "select", Members: []string{"Local", "DIRECT", "Unknown", "Auto", "From cache"},
			SelectableMembers: []string{"Local", "DIRECT", "Auto"}, Providers: []string{"Cached", "Missing"}},
		{Name: "Auto", Type: "url-test", Members: []string{"DIRECT"}, SelectableMembers: []string{}, Providers: []string{}},
		{Name: "All providers", Type: "select", Members: []string{}, SelectableMembers: []string{}, Providers: sources},
		{Name: "All", Type: "select", Members: []string{}, SelectableMembers: []string{}, Providers: sources},
	}) {
		t.Fatalf("unexpected declarations: %+v", view)
	}
	disabled, err := profile.PreviewSavedNodes(append(input, []byte("profile: {store-selected: false}\n")...), scope)
	if err != nil || disabled.StoreSelected || len(disabled.Groups) != 4 || len(disabled.Groups[0].SelectableMembers) != 0 {
		t.Fatalf("disabled profile preview: %+v, %v", disabled, err)
	}
	want := []profile.SavedProvider{
		{Name: "Cached", State: "available", Nodes: []string{"From cache"}},
		{Name: "Escape", State: "unavailable", Nodes: []string{}},
		{Name: "File", State: "available", Nodes: []string{"From file"}},
		{Name: "Inline", State: "available", Nodes: []string{"Inline node"}},
		{Name: "Missing", State: "missing", Nodes: []string{}},
	}
	if !reflect.DeepEqual(view.Providers, want) {
		t.Fatalf("unexpected provider source results: %+v", view.Providers)
	}
}

func TestPreviewSavedExternalSourceDeclarations(t *testing.T) {
	scope := profile.MaterialScope{RuntimeHome: t.TempDir(), ConfigurationID: "chosen"}
	input := []byte(`rules: ['malformed rule']
rule-providers:
  File: {type: file, path: ./missing-rule-file.yaml, behavior: domain}
  Remote: {type: http, url: 'https://127.0.0.1:1/rules', behavior: classical}
  Inline: {type: inline, behavior: classical, payload: ['not a valid rule']}
`)
	view, err := profile.PreviewSavedNodes(input, scope)
	if err != nil || !reflect.DeepEqual(view.RuleProviders, []string{"File", "Inline", "Remote"}) || len(view.Providers) != 0 {
		t.Fatalf("rule-only declarations: %+v, %v", view, err)
	}
	view, err = profile.PreviewSavedNodes(append(input, []byte("proxy-providers: {Node: {type: http, url: 'https://127.0.0.1:1/nodes'}}\n")...), scope)
	if err != nil || len(view.RuleProviders) != 3 ||
		!reflect.DeepEqual(view.Providers, []profile.SavedProvider{{Name: "Node", State: "missing", Nodes: []string{}}}) {
		t.Fatalf("declarations in both namespaces: %+v, %v", view, err)
	}
	view, err = profile.PreviewSavedNodes([]byte("proxies: []\n"), scope)
	if err != nil || view.RuleProviders == nil || len(view.RuleProviders) != 0 || len(view.Providers) != 0 {
		t.Fatalf("empty declarations: %+v, %v", view, err)
	}
}

func writePreviewFile(t *testing.T, path string, body []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
}

func writePreviewCache(t *testing.T, home, id, name string, declaration map[string]any, node string) {
	t.Helper()
	// Encode a committed runtime record using the pre-preview cache identity
	// and framing, independently of the new read path.
	source, err := json.Marshal([]any{id, name, declaration})
	if err != nil {
		t.Fatal(err)
	}
	identity := sha256.Sum256(source)
	body := []byte("proxies: [{name: " + node + ", type: direct}]\n")
	digest := sha256.Sum256(body)
	header, err := json.Marshal(map[string]any{"digest": hex.EncodeToString(digest[:]), "updatedAt": 1})
	if err != nil {
		t.Fatal(err)
	}
	cache := new(bytes.Buffer)
	if err := binary.Write(cache, binary.BigEndian, uint32(len(header))); err != nil {
		t.Fatal(err)
	}
	cache.Write(header)
	cache.Write(body)
	writePreviewFile(t, filepath.Join(home, "proxy-providers", hex.EncodeToString(identity[:]), "resource"), cache.Bytes())
}

func TestPreviewSavedNodesExcludesUnselectableMembersAndReportsMissingFiles(t *testing.T) {
	scope := profile.MaterialScope{RuntimeHome: t.TempDir(), ConfigurationID: "chosen"}
	input := []byte(`proxies: [{name: Local, type: http}, {name: Suppressed, type: http}]
proxy-groups:
  - {name: Pick, type: select, proxies: [Local, Suppressed, DIRECT], exclude-filter: 'Suppressed'}
  - {name: Skip direct, type: select, proxies: [Local, DIRECT], exclude-type: 'dIrEcT'}
proxy-providers:
  Missing: {type: file, path: ./nested/not-cached.yaml}
  Invalid: {type: file, path: ../outside.yaml}
`)
	view, err := profile.PreviewSavedNodes(input, scope)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(view.Groups[0].SelectableMembers, []string{"Local", "DIRECT"}) ||
		!reflect.DeepEqual(view.Groups[1].SelectableMembers, []string{"Local"}) {
		t.Errorf("unexpected selectable members: %+v", view.Groups)
	}
	want := []profile.SavedProvider{
		{Name: "Invalid", State: "unavailable", Nodes: []string{}},
		{Name: "Missing", State: "missing", Nodes: []string{}},
	}
	if !reflect.DeepEqual(view.Providers, want) {
		t.Errorf("unexpected provider source results: %+v", view.Providers)
	}
}
