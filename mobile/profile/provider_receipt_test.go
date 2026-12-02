package profile_test

import (
	"testing"

	"github.com/metacubex/mihomo/mobile/profile"
)

func TestUnsupportedProviderFallbackRetainsTheOriginalSubscription(t *testing.T) {
	const valid = `proxies:
  - name: m1b-node
    server: 192.0.2.1
    port: 443
    password: documentation-only
    sni: node.example.invalid
    type: trojan
proxy-groups:
  - name: m1b-proxy
    type: select
    proxies: [m1b-node]
rules:
  - MATCH,m1b-proxy
`
	const provider = `proxy-providers:
  external:
    type: http
    url: https://example.invalid/nodes.yaml
`
	for _, tc := range []struct{ name, input, state, code string }{
		{"remote", valid + provider, "ready", ""},
		{"unknown-top-level", "proxies: [{name: unsupported, type: invalid}]\nrules: ['MATCH,DIRECT']\n", "deferred", "PROFILE_ADAPTER_DEFERRED"},
		{"unknown-fallback", valid + provider + "    payload: [{name: unsupported, type: invalid}]\n", "deferred", "PROFILE_RESOURCE_DEFERRED"},
		{"known-malformed", valid + provider + "    payload: [{name: broken, type: ss, cipher: missing-cipher}]\n", "invalid", "PROFILE_PARSE_INVALID"},
		{"syntax", "proxies: [\n", "invalid", "PROFILE_FORMAT_INVALID"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := profile.Prepare(tc.name, []byte(tc.input), t.TempDir())
			t.Logf("state=%s code=%s", got.State, got.Code)
			if got.State != tc.state || got.Code != tc.code {
				t.Fatalf("want state=%s code=%s", tc.state, tc.code)
			}
		})
	}
}
