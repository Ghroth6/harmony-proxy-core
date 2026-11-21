//go:build with_gvisor && !no_tailscale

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

func TestTailscalePreparationChecksConfigurationWithoutStartingThePeer(t *testing.T) {
	home := t.TempDir()
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusForbidden)
	}))
	defer server.Close()
	input := []byte(fmt.Sprintf(`proxies:
  - name: candidate
    type: tailscale
    hostname: private-peer
    control-url: %q
    auth-key: fixture-registration-key
    state-dir: isolated-state
rules: ['MATCH,candidate']
`, server.URL))
	if receipt := profile.Prepare("owned-tailscale-parse", input, home); receipt.State != "ready" || receipt.Code != "" {
		t.Fatalf("accepted Tailscale configuration did not prepare: %+v", receipt)
	}
	entries, err := os.ReadDir(home)
	if err != nil || len(entries) != 0 || requests.Load() != 0 {
		t.Fatalf("Tailscale precheck created state or called the controller: state %v, requests %d, error %v", entries, requests.Load(), err)
	}
}
