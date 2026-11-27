package subscription_test

import (
	"context"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/metacubex/mihomo/component/ca"
	"github.com/metacubex/mihomo/config"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/hub/executor"
	"github.com/metacubex/mihomo/listener/inner"
	"github.com/metacubex/mihomo/mobile/subscription"
)

func TestOnlyOneBoundedSubscriptionIntervalHeaderIsReturned(t *testing.T) {
	inner.New(nil)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/duplicate":
			w.Header().Add("profile-update-interval", "2")
			w.Header().Add("profile-update-interval", "3")
		case "/oversized":
			w.Header().Set("profile-update-interval", strings.Repeat("1", 128))
		default:
			w.Header().Set("profile-update-interval", "120")
		}
		fmt.Fprint(w, "complete source")
	}))
	defer server.Close()
	for path, wanted := range map[string]string{"/duplicate": "", "/oversized": "", "/valid": "120"} {
		result := subscription.Fetch(context.Background(), server.URL+path, 64)
		if result.Code != "" || string(result.Body) != "complete source" || result.UpdateInterval != wanted {
			t.Fatalf("%s interval %q with result %q and body %q", path, result.UpdateInterval, result.Code, result.Body)
		}
	}
}

func TestHttpSourceUsesDirectOnlyBeforeInternalDelivery(t *testing.T) {
	inner.New(nil)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "/valid", http.StatusTemporaryRedirect)
			return
		}
		if r.URL.Path == "/missing" {
			w.WriteHeader(http.StatusNotFound)
			_, _ = fmt.Fprint(w, "mode: rule\n")
			return
		}
		w.Header().Set("subscription-userinfo", "upload=0; total=20")
		w.Header().Set("profile-update-interval", "6")
		_, _ = fmt.Fprint(w, "mode: rule\n")
	}))
	defer server.Close()

	result := subscription.Fetch(context.Background(), server.URL+"/redirect", 64)
	if result.Code != "" || result.Route != "direct" || result.HTTPStatus != 200 || string(result.Body) != "mode: rule\n" ||
		result.UserInfo != "upload=0; total=20" || result.UpdateInterval != "6" {
		t.Fatalf("unexpected direct receipt: %+v", result)
	}
	missing := subscription.Fetch(context.Background(), server.URL+"/missing", 64)
	if missing.Code != "HTTP_RESPONSE_ERROR" || missing.HTTPStatus != 404 || len(missing.Body) != 0 {
		t.Fatalf("non-success response counted as configuration: %+v", missing)
	}
	limited := subscription.Fetch(context.Background(), server.URL, 10)
	if limited.Code != "HTTP_BODY_LIMIT" || len(limited.Body) != 0 {
		t.Fatalf("oversized result was published: %+v", limited)
	}
}

func TestTlsVerificationAndDowngradeDoNotSendPlaintext(t *testing.T) {
	inner.New(nil)
	var clearRequests atomic.Int32
	clear := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		clearRequests.Add(1)
		_, _ = fmt.Fprint(w, "cleartext payload")
	}))
	defer clear.Close()
	secure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/downgrade" {
			http.Redirect(w, r, clear.URL, http.StatusFound)
			return
		}
		_, _ = fmt.Fprint(w, "secure payload")
	}))
	defer secure.Close()

	untrusted := subscription.Fetch(context.Background(), secure.URL, 64)
	if untrusted.Code != "HTTP_TLS_FAILED" || len(untrusted.Body) != 0 {
		t.Fatalf("TLS verification failure: %+v", untrusted)
	}
	trust := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: secure.Certificate().Raw})
	if err := ca.AddCertificate(string(trust)); err != nil {
		t.Fatal(err)
	}
	defer ca.ResetCertificate()
	good := subscription.Fetch(context.Background(), secure.URL, 64)
	if good.Code != "" || string(good.Body) != "secure payload" {
		t.Fatalf("trusted TLS response: %+v", good)
	}
	blocked := subscription.Fetch(context.Background(), secure.URL+"/downgrade", 64)
	if blocked.Code != "HTTP_HTTPS_DOWNGRADE" || len(blocked.Body) != 0 || blocked.RedirectURL != clear.URL || clearRequests.Load() != 0 {
		t.Fatalf("downgrade was attempted or hidden: %+v, clear requests %d", blocked, clearRequests.Load())
	}
}

func TestProxyConnectFailureDoesNotRetryDirect(t *testing.T) {
	const fixtureHome = "CLASHOH_SUBSCRIPTION_TEST_HOME"
	home := os.Getenv(fixtureHome)
	if home == "" {
		child := exec.Command(os.Args[0], "-test.run=^TestProxyConnectFailureDoesNotRetryDirect$", "-test.v")
		child.Env = append(os.Environ(), fixtureHome+"="+t.TempDir())
		if output, err := child.CombinedOutput(); err != nil {
			t.Fatalf("proxy fixture failed: %v\n%s", err, output)
		}
		return
	}
	var originRequests, connects atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		originRequests.Add(1)
		_, _ = fmt.Fprint(w, "must not be read directly")
	}))
	defer origin.Close()
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect {
			connects.Add(1)
		}
		w.WriteHeader(http.StatusForbidden)
	}))
	defer proxy.Close()
	proxyURL, err := url.Parse(proxy.URL)
	if err != nil {
		t.Fatal(err)
	}

	C.SetHomeDir(home)
	cfg, err := config.Parse([]byte(fmt.Sprintf("mode: rule\nproxies:\n  - name: local-block\n    type: http\n    server: 127.0.0.1\n    port: %s\nrules:\n  - MATCH,local-block\n", proxyURL.Port())))
	if err != nil {
		t.Fatal(err)
	}
	executor.ApplyConfig(cfg, true)
	defer executor.Shutdown()
	result := subscription.Fetch(context.Background(), origin.URL, 64)
	if result.Code != "HTTP_DOWNLOAD_FAILED" || result.Route != "inner" || result.HTTPStatus != 0 ||
		len(result.Body) != 0 || originRequests.Load() != 0 || connects.Load() == 0 {
		t.Fatalf("internal failure was lost or caused direct traffic: %+v; origin=%d, connect=%d", result, originRequests.Load(), connects.Load())
	}
}

func TestDowngradeConsentRequiresTheExactSecureAndPlaintextURLs(t *testing.T) {
	inner.New(nil)
	var clearRequests atomic.Int32
	clear := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		clearRequests.Add(1)
		w.Header().Set("subscription-userinfo", "upload=0; download=15; total=20")
		_, _ = fmt.Fprint(w, "checked response")
	}))
	defer clear.Close()
	var moved atomic.Bool
	secure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		target := clear.URL + "/same?size=1"
		if moved.Load() {
			target = clear.URL + "/same?size=2"
		}
		http.Redirect(w, r, target, http.StatusTemporaryRedirect)
	}))
	defer secure.Close()
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: secure.Certificate().Raw})
	if err := ca.AddCertificate(string(cert)); err != nil {
		t.Fatal(err)
	}
	defer ca.ResetCertificate()

	first := subscription.Fetch(context.Background(), secure.URL+"/first", 128)
	if first.Code != "HTTP_HTTPS_DOWNGRADE" || first.RedirectFrom != secure.URL+"/first" ||
		first.RedirectURL != clear.URL+"/same?size=1" || clearRequests.Load() != 0 {
		t.Fatalf("challenge sent plaintext or lost transition: %+v requests %d", first, clearRequests.Load())
	}
	permit := &subscription.DowngradeConsent{From: first.RedirectFrom, Target: first.RedirectURL}
	if other := subscription.FetchWithConsent(context.Background(), secure.URL+"/other", 128, permit); other.Code != "HTTP_HTTPS_DOWNGRADE" || clearRequests.Load() != 0 {
		t.Fatalf("different secure endpoint reused consent: %+v", other)
	}
	moved.Store(true)
	if changed := subscription.FetchWithConsent(context.Background(), secure.URL+"/first", 128, permit); changed.Code != "HTTP_HTTPS_DOWNGRADE" || clearRequests.Load() != 0 {
		t.Fatalf("different cleartext target reused consent: %+v", changed)
	}
	moved.Store(false)
	exact := subscription.FetchWithConsent(context.Background(), secure.URL+"/first", 128, permit)
	if exact.Code != "" || string(exact.Body) != "checked response" || exact.UserInfo != "upload=0; download=15; total=20" || clearRequests.Load() != 1 {
		t.Fatalf("matching explicit consent failed: %+v requests %d", exact, clearRequests.Load())
	}
}
