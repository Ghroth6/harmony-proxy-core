package profile_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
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
    Payload: [{name: unsupported, type: invalid}]
rules: ['MATCH,DIRECT']
`
	result := profile.Prepare("proxy-payload", []byte(input), t.TempDir())
	if result.State != "deferred" || result.Code != "PROFILE_RESOURCE_DEFERRED" {
		t.Fatalf("case-insensitive provider payload escaped the side-effect scope: %+v", result)
	}
}
