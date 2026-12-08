package profile_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/metacubex/mihomo/config"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/mobile/georesource"
	"github.com/metacubex/mihomo/mobile/profile"
)

func TestGeoUsesPackageOnlyForItsExactConfiguredSource(t *testing.T) {
	raw := config.DefaultRawConfig()
	if got := profile.GeoSettings(raw).PackagedSources; !slices.Equal(got, []georesource.Kind{georesource.Country, georesource.GeoSite}) {
		t.Fatalf("bundled default sources: %v", got)
	}
	raw.GeoXUrl.GeoSite = "https://geo.example/site"
	if got := profile.GeoSettings(raw).PackagedSources; !slices.Equal(got, []georesource.Kind{georesource.Country}) {
		t.Fatalf("custom source incorrectly has bundled fallback: %v", got)
	}
}

func TestPrepareChecksActualRuleReferencesInItsOwnDirectory(t *testing.T) {
	root := t.TempDir()
	sentinel := filepath.Join(root, "owner-marker")
	if err := os.WriteFile(sentinel, []byte("preserved"), 0o600); err != nil {
		t.Fatal(err)
	}
	home := C.Path.HomeDir()
	valid := []byte("mode: rule\nrules:\n  - MATCH,DIRECT\n")
	ready := profile.Prepare("ready", valid, root)
	if ready.State != "ready" || ready.Code != "" || ready.OperationID != "ready" ||
		ready.InputDigest != "sha256:b5b6c946599ba24dcbd5ae949a411bf7322d8e2ccb5376eae4c8fe27a4fd1833" {
		t.Fatalf("ready receipt: %+v", ready)
	}
	invalid := profile.Prepare("invalid", []byte("mode: rule\nrules:\n  - MATCH,missing-route\n"), root)
	if invalid.State != "invalid" || invalid.Code != "PROFILE_PARSE_INVALID" || invalid.InputDigest == ready.InputDigest {
		t.Fatalf("invalid semantic input: %+v", invalid)
	}
	after := profile.Prepare("retry", valid, root)
	if after.State != "ready" || C.Path.HomeDir() != home {
		t.Fatalf("failed previous parse changed preparation home or admitted values: %+v, home %q", after, C.Path.HomeDir())
	}
	if profile.EnterRuntime() {
		t.Fatal("the process admitted runtime after profile preparation")
	}
	children, err := os.ReadDir(root)
	if err != nil || len(children) != 1 || children[0].Name() != "owner-marker" {
		t.Fatalf("scratch directory was not retired: %v, %v", children, err)
	}
	contents, err := os.ReadFile(sentinel)
	if err != nil || string(contents) != "preserved" {
		t.Fatalf("preparation changed owner file: %q %v", contents, err)
	}
}

func TestPrepareDefersResourceSideEffects(t *testing.T) {
	var requests atomic.Int32
	remote := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { requests.Add(1) }))
	defer remote.Close()
	root := t.TempDir()
	provider := []byte(fmt.Sprintf("proxy-providers:\n  remote:\n    type: http\n    url: %s\n    payload: [{name: unowned, type: zerotier}]\nrules: [\"MATCH,DIRECT\"]\n", remote.URL))
	result := profile.Prepare("unowned-provider", provider, root)
	if result.State != "deferred" || result.Code != "PROFILE_RESOURCE_DEFERRED" {
		t.Fatalf("admitted an unowned provider: %+v", result)
	}
	logic := profile.Prepare("geo-logic", []byte("geodata-mode: false\nrules: [\"AND,((GEOIP,CN),(NETWORK,TCP)),DIRECT\"]\n"), root)
	if logic.State != "ready" || len(logic.PackageGeo) != 1 || logic.PackageGeo[0] != "mmdb" {
		t.Fatalf("nested GEO matcher was not scoped to Country: %+v", logic)
	}
	inactive := profile.Prepare("inactive-dns", []byte("dns:\n  nameserver-policy:\n    geosite:cn: [1.1.1.1]\n"), root)
	if inactive.State != "ready" || len(inactive.PackageGeo) != 0 {
		t.Fatalf("inactive DNS incorrectly demanded an asset: %+v", inactive)
	}
	active := profile.Prepare("active-dns", []byte("dns:\n  enable: true\n  nameserver: ['system://']\n  nameserver-policy:\n    geosite:cn: [1.1.1.1]\n"), root)
	if active.State != "ready" || len(active.PackageGeo) != 1 || active.PackageGeo[0] != "geosite" {
		t.Fatalf("active DNS demand: %+v", active)
	}
	available := profile.Prepare("static", []byte("proxies:\n  - name: local\n    type: http\n    server: 127.0.0.1\n    port: 12345\nproxy-groups:\n  - name: configured\n    type: select\n    proxies: [local, DIRECT]\nrules: [\"MATCH,configured\"]\n"), root)
	if available.State != "ready" || available.Code != "" {
		t.Fatalf("plain static proxy graph failed semantic preparation: %+v", available)
	}
	if requests.Load() != 0 {
		t.Fatalf("deferred preparation contacted the configured provider %d times", requests.Load())
	}
	children, err := os.ReadDir(root)
	if err != nil || len(children) != 0 {
		t.Fatalf("deferred preparation wrote files: %v, %v", children, err)
	}
}

func TestPreparePersistentFakeIPValidatesWithoutTouchingAnyCache(t *testing.T) {
	root := t.TempDir()
	cache := filepath.Join(root, "cache.db")
	if err := os.WriteFile(cache, []byte("preexisting owner data"), 0o600); err != nil {
		t.Fatal(err)
	}
	valid := []byte("dns: {enable: true, enhanced-mode: fake-ip, fake-ip-range: 28.0.0.0/8, nameserver: ['system://']}\nprofile: {store-fake-ip: true}\n")
	result := profile.Prepare("durable-fake-ip", valid, root)
	if result.State != "ready" || result.InputDigest == "" {
		t.Fatalf("precheck did not validate the effective fake-IP profile: %+v", result)
	}
	bad := []byte("dns: {enable: true, enhanced-mode: fake-ip, fake-ip-range: 28.0.0.0/32, nameserver: ['system://']}\nprofile: {store-fake-ip: true}\n")
	if result := profile.Prepare("invalid-pool", bad, root); result.State != "invalid" || result.Code != "PROFILE_PARSE_INVALID" {
		t.Fatalf("precheck accepted an unusable pool: %+v", result)
	}
	saved, err := os.ReadFile(cache)
	children, listErr := os.ReadDir(root)
	if err != nil || listErr != nil || string(saved) != "preexisting owner data" || len(children) != 1 {
		t.Fatalf("preparation retained scratch or changed the existing cache: %s %v %v %v", saved, children, err, listErr)
	}
}

func TestPrepareReportsActualDNSAndSnifferParseFailures(t *testing.T) {
	root := t.TempDir()
	for _, input := range []string{
		"dns: {enable: true, nameserver: []}\n",
		"dns: {enable: true, nameserver: ['system://'], default-nameserver: []}\n",
		"sniffer: {enable: true, sniff: {HTTP: {ports: ['8000-not-a-port']}}}\n",
	} {
		if result := profile.Prepare("invalid-setting", []byte(input), root); result.State != "invalid" || result.Code != "PROFILE_PARSE_INVALID" {
			t.Fatalf("invalid configuration got %+v: %q", result, input)
		}
	}
}

func TestPrepareDefersTlsCredentialFileWithUpstreamFieldCasing(t *testing.T) {
	result := profile.Prepare("tls", []byte("proxies:\n  - name: local\n    type: http\n    server: 127.0.0.1\n    port: 12345\n    TLS: true\n    Certificate: client.pem\n    PRIVATE_KEY: key.pem\n"), t.TempDir())
	if result.State != "deferred" || result.Code != "PROFILE_ADAPTER_DEFERRED" {
		t.Fatalf("TLS constructor entered from a differently cased option: %+v", result)
	}
}

func TestPrepareStaticAutomaticGroupsWithoutHealthRequests(t *testing.T) {
	var requests atomic.Int32
	endpoint := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer endpoint.Close()
	root := t.TempDir()
	for _, kind := range []string{"url-test", "fallback", "load-balance"} {
		input := []byte(fmt.Sprintf("proxy-groups:\n - {name: A, type: %s, proxies: [DIRECT, REJECT], url: %q}\nrules: ['MATCH,A']\n", kind, endpoint.URL))
		if got := profile.Prepare(kind, input, root); got.State != "ready" || got.Code != "" {
			t.Fatalf("%s did not reach scoped fixed parser: %+v", kind, got)
		}
	}
	if requests.Load() != 0 {
		t.Fatalf("preparing static automatic groups made %d health requests", requests.Load())
	}
}

func TestPrepareBaseOutboundProfilesThroughTheFixedParser(t *testing.T) {
	const server = "    server: 127.0.0.1\n    port: 33887\n"
	const userID = "    uuid: 064f7d13-9df6-42f8-897a-2e78c1b5c132\n"
	root := t.TempDir()
	for _, fixture := range []struct{ kind, fields string }{
		{"direct", ""},
		{"dns", ""},
		{"reject", ""},
		{"rematch", "    target-rematch-name: matched-inbound\n"},
		{"http", server},
		{"socks5", server},
		{"ss", server + "    cipher: aes-128-gcm\n    password: local-fixture\n"},
		{"ssr", server + "    cipher: aes-128-cfb\n    obfs: plain\n    protocol: origin\n    password: local-fixture\n"},
		{"vmess", server + userID + "    alterId: 0\n    cipher: auto\n    network: tcp\n"},
		{"vless", server + userID + "    network: tcp\n"},
		{"trojan", server + "    password: local-fixture\n    sni: fixture.test\n"},
		{"snell", server + "    version: 4\n    psk: local-fixture\n"},
		{"ssh", server + "    username: fixture\n    password: local-fixture\n"},
	} {
		t.Run(fixture.kind, func(t *testing.T) {
			input := []byte("proxies:\n  - name: chosen\n    type: " + fixture.kind + "\n" + fixture.fields + "rules: ['MATCH,chosen']\n")
			result := profile.Prepare("base-"+fixture.kind, input, root)
			if result.State != "ready" || result.Code != "" {
				t.Fatalf("base outbound %s was not prepared: %+v", fixture.kind, result)
			}
		})
	}
}

func TestPrepareChecksBaseOutboundValuesAndDefersExternalConstructorInputs(t *testing.T) {
	root := t.TempDir()
	for _, fixture := range []struct{ name, input, state, code string }{
		{"ordinary-dial-options", "    type: ss\n    server: 127.0.0.1\n    port: 12345\n    cipher: aes-128-gcm\n    password: fixture\n    tfo: true\n    mptcp: true\n", "ready", ""},
		{"rematch-missing-target", "    type: rematch\n", "invalid", "PROFILE_PARSE_INVALID"},
		{"invalid-shadowsocks-cipher", "    type: ss\n    server: 127.0.0.1\n    port: 12345\n    cipher: fixture-unknown\n    password: local-fixture\n", "invalid", "PROFILE_PARSE_INVALID"},
		{"local-ssh-file", "    type: ssh\n    server: 127.0.0.1\n    port: 12345\n    username: fixture\n    PRIVATE-KEY: ./not-a-preparation-asset\n", "deferred", "PROFILE_ADAPTER_DEFERRED"},
		{"vmess-shared-transport", "    type: vmess\n    server: 127.0.0.1\n    port: 12345\n    network: grpc\n    uuid: 064f7d13-9df6-42f8-897a-2e78c1b5c132\n    alterId: 0\n    cipher: auto\n", "ready", ""},
		{"snell-reusable", "    type: snell\n    server: 127.0.0.1\n    port: 12345\n    version: 4\n    reuse: true\n    psk: local-fixture\n", "ready", ""},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			input := []byte("proxies:\n  - name: chosen\n" + fixture.input + "rules: ['MATCH,chosen']\n")
			result := profile.Prepare(fixture.name, input, root)
			if result.State != fixture.state || result.Code != fixture.code {
				t.Fatalf("outbound preparation: %+v", result)
			}
		})
	}
}
