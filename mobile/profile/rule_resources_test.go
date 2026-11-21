package profile_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/metacubex/mihomo/mobile/profile"
)

func TestOwnedRuleProviderDeclarationsPrepareWithoutAcquiringResources(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { requests.Add(1) }))
	defer server.Close()
	input := fmt.Sprintf(`mode: rule
rule-providers:
  remote:
    type: http
    behavior: domain
    url: %s
  local:
    type: file
    behavior: ipcidr
    format: mrs
    path: rules/local.mrs
  fixed:
    type: inline
    behavior: classical
    payload: ['DOMAIN,example.test']
rules: ['RULE-SET,remote,REJECT', 'RULE-SET,local,REJECT', 'RULE-SET,fixed,REJECT', 'MATCH,DIRECT']
`, server.URL)
	root := t.TempDir()
	if accepted := profile.Prepare("rule-provider-candidate", []byte(input), root); accepted.State != "ready" || accepted.Code != "" {
		t.Fatalf("ordinary rule declarations did not receive a real parser receipt: %+v", accepted)
	}
	for _, candidate := range []string{
		strings.Replace(input, "rules/local.mrs", "../external.mrs", 1),
		strings.Replace(input, "DOMAIN,example.test", "GEOSITE,controlled-unknown", 1),
	} {
		if checked := profile.Prepare("unowned-rule-resource", []byte(candidate), root); checked.State != "deferred" || checked.Code != "PROFILE_RESOURCE_DEFERRED" {
			t.Fatalf("unowned external resource reached preparation: %+v", checked)
		}
	}
	entries, err := os.ReadDir(root)
	if err != nil || len(entries) != 0 || requests.Load() != 0 {
		t.Fatalf("preparation touched storage or transport: entries=%v, requests=%d, error=%v", entries, requests.Load(), err)
	}
}
