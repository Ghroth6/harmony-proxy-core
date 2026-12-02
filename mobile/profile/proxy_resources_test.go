package profile_test

import (
	"bytes"
	"runtime/pprof"

	"fmt"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"

	"github.com/metacubex/mihomo/config"
	"testing"

	"github.com/metacubex/mihomo/mobile/profile"
)

func TestProxyProviderPreparationChecksDeclarationsWithoutFetchingOrReadingLists(t *testing.T) {
	var requests atomic.Int32
	peer := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { requests.Add(1) }))
	defer peer.Close()
	source := []byte(fmt.Sprintf(`proxy-providers:
  remote: {type: http, url: %q, interval: 30}
  local: {type: file, path: ./lists/local.yaml}
  own:
    type: inline
    payload:
      - {name: supplied, type: direct}
proxy-groups:
  - {name: selected, type: select, use: [remote, local, own]}
rules: ['MATCH,selected']
`, peer.URL))
	root := t.TempDir()
	result := profile.Prepare("proxy-resources", source, root)
	if result.State != "ready" || result.Code != "" || requests.Load() != 0 {
		t.Fatalf("declared resources were read or prevented isolated preparation: %+v, %d requests", result, requests.Load())
	}
	contents, err := os.ReadDir(root)
	if err != nil || len(contents) != 0 {
		t.Fatalf("preparation retained a working resource file: %v, %v", contents, err)
	}
}

func TestProxyProviderPreparationRejectsSideEffectingPayloadWithCaseFoldedKeys(t *testing.T) {
	const input = `proxy-providers:
  inline:
    Type: inline
    Payload: [{name: candidate, type: ssh, server: 127.0.0.1, port: 1, username: fixture, PRIVATE_KEY: local.pem}]
rules: ['MATCH,DIRECT']
`
	result := profile.Prepare("proxy-payload", []byte(input), t.TempDir())
	if result.State != "deferred" || result.Code != "PROFILE_RESOURCE_DEFERRED" {
		t.Fatalf("case-insensitive provider payload escaped the side-effect scope: %+v", result)
	}
}

func TestProviderAdmissionChecksEffectiveRowsAndKeepsPreparationSeparate(t *testing.T) {
	const base = `proxy-providers:
  p:
    type: inline
    payload: [%s]
%s
rules: ['MATCH,DIRECT']
`
	const ordinary = "{name: candidate, type: ss, server: 127.0.0.1, port: 1, cipher: aes-128-gcm, password: fixture, tfo: true, mptcp: true}"
	const keyFile = "{name: candidate, type: ssh, server: 127.0.0.1, port: 1, username: fixture, private_key: scoped.key}"
	const rewrite = `    override:
      override-expr: ['.type = "zerotier"']`
	for _, tc := range []struct{ name, row, override, state, code string }{
		{"dial-options", ordinary, "", "ready", ""},
		{"harmless-override", ordinary, `    override:
      override-expr: ['.tfo = true']`, "ready", ""},
		{"changed-constructor", ordinary, rewrite, "deferred", "PROFILE_RESOURCE_DEFERRED"},
		{"credential-path", keyFile, "", "deferred", "PROFILE_RESOURCE_DEFERRED"},
		{"unknown-protocol", "{name: candidate, type: unknown}", "", "deferred", "PROFILE_RESOURCE_DEFERRED"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := []byte(fmt.Sprintf(base, tc.row, tc.override))
			got := profile.Prepare(tc.name, input, t.TempDir())
			if got.State != tc.state || got.Code != tc.code {
				t.Fatalf("admission: %+v", got)
			}
		})
	}
	raw, err := profile.DecodeRuntime([]byte(fmt.Sprintf(base, ordinary, rewrite)))
	if err != nil {
		t.Fatal(err)
	}
	// The same callback is captured by the real managed parser for later file/HTTP updates.
	parsed, err := config.ParseRawConfig(raw)
	if err == nil {
		_ = profile.ReleaseParsed(parsed)
		t.Fatal("runtime constructed an unscoped provider planet after overrides")
	}
	if !strings.Contains(err.Error(), "runtime-owned") {
		t.Fatal(err)
	}
	// A provider without an explicitly bound configuration owner cannot resolve an SSH key.
	if err := raw.MobileProviderAdmission(map[string]any{"type": "ssh", "private-key": "scoped.key"}); err == nil {
		t.Fatal("unbound provider admitted a credential file")
	}
}

func TestPlatformOutboundDeferralChecksOnlyTheEffectivePlatformRestriction(t *testing.T) {
	for _, tc := range []struct {
		proxy map[string]any
		code  string
	}{
		{map[string]any{"type": "hysteria", "protocol": "udp", "OBFS_PROTOCOL": "faketcp"}, "PROFILE_HYSTERIA_FAKE_TCP_UNAVAILABLE"},
		{map[string]any{"type": "hysteria", "protocol": "faketcp", "obfs-protocol": "udp"}, ""},
		{map[string]any{"type": "ssh", "private-key": "scoped.key"}, ""},
		{map[string]any{"type": "masque", "network": "h2"}, ""},
	} {
		if got := profile.PlatformOutboundDeferral([]map[string]any{tc.proxy}); got != tc.code {
			t.Fatalf("got %q, want %q", got, tc.code)
		}
	}
}

func TestPreparingAnyTLSProviderDoesNotLeaveAnIdleSessionWorker(t *testing.T) {
	// The idle routine has no work until the first stream. A long interval
	// makes a leaked worker observable even after its candidate has been closed.
	workers := func() int {
		var stacks bytes.Buffer
		if err := pprof.Lookup("goroutine").WriteTo(&stacks, 2); err != nil {
			t.Fatal(err)
		}
		return strings.Count(stacks.String(), "github.com/metacubex/mihomo/transport/anytls/util.StartRoutine.func1(")
	}
	before := workers()
	const input = "proxy-providers:\n  fixture:\n    type: inline\n    payload:\n      - {name: first, type: anytls, server: 127.0.0.1, port: 1, password: fixture, idle-session-check-interval: 7200}\n"
	for _, tc := range []struct{ name, extra, state string }{
		{"released", "", "ready"},
		{"partial", "      - {name: second, type: zerotier}\n", "deferred"},
	} {
		got := profile.Prepare(tc.name, []byte(input+tc.extra+"rules: ['MATCH,DIRECT']\n"), t.TempDir())
		if got.State != tc.state || workers() != before {
			t.Fatalf("provider preparation retained an idle worker: %+v", got)
		}
	}
}

type trackedCandidateMember struct {
	C.Proxy
	closed int
}

func (p *trackedCandidateMember) Close() error { p.closed++; return nil }

type trackedCandidateProvider struct {
	P.ProxyProvider
	kind   P.VehicleType
	member C.Proxy
}

func (p trackedCandidateProvider) Close() error               { return nil }
func (p trackedCandidateProvider) VehicleType() P.VehicleType { return p.kind }
func (p trackedCandidateProvider) Proxies() []C.Proxy         { return []C.Proxy{p.member} }

func TestReleasingParsedProvidersClosesOwnedMembersOnce(t *testing.T) {
	top, supplied := &trackedCandidateMember{}, &trackedCandidateMember{}
	err := config.ReleaseProxyState(map[string]C.Proxy{"top": top}, map[string]P.ProxyProvider{
		"compatible": trackedCandidateProvider{kind: P.Compatible, member: top},
		"inline":     trackedCandidateProvider{kind: P.Inline, member: supplied},
	})
	if err != nil || top.closed != 1 || supplied.closed != 1 {
		t.Fatalf("release: top %d, supplied %d, %v", top.closed, supplied.closed, err)
	}
}
