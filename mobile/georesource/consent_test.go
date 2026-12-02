package georesource_test

import (
	"context"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/metacubex/mihomo/component/ca"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/mobile/georesource"
)

func TestGeoFirstFetchReopensExactConsentAndStopsChangedTransitions(t *testing.T) {
	accepted := siteData(t, "after.example")
	var plaintext atomic.Int32
	var valid atomic.Bool
	clear := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		plaintext.Add(1)
		if !valid.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Write(accepted)
	}))
	defer clear.Close()
	var changed atomic.Bool
	var changedOrigin atomic.Bool
	tls := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := "/transition"
		if changedOrigin.Load() {
			origin = "/new-transition"
		}
		if r.URL.Path != origin {
			http.Redirect(w, r, origin, http.StatusFound)
			return
		}
		path := "/before"
		if changed.Load() {
			path = "/after"
		}
		http.Redirect(w, r, clear.URL+path, http.StatusFound)
	}))
	defer tls.Close()
	certificate := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tls.Certificate().Raw})
	if err := ca.AddCertificate(string(certificate)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(ca.ResetCertificate)

	root := t.TempDir()
	store, err := georesource.NewStore(root)
	if err != nil {
		t.Fatal(err)
	}
	const owner = "profile-a"
	acquire := func(source string) (C.Rule, error) {
		t.Helper()
		scope, err := georesource.NewScope(context.Background(), root, georesource.Settings{Owner: owner, Loader: "memconservative",
			Sources: map[georesource.Kind]string{georesource.GeoSite: source}})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { scope.Close() })
		return georesource.Parser(scope, false)("GEOSITE", "TEST", "REJECT", nil, nil)
	}
	blocked := func(source string, before int32) {
		t.Helper()
		if _, err := acquire(source); georesource.RuntimeCode(err) != "GEO_HTTP_HTTPS_DOWNGRADE" || plaintext.Load() != before {
			t.Fatalf("expected challenge before a cleartext request: %v, total %d", err, plaintext.Load())
		}
	}
	pending := func() georesource.Challenge {
		t.Helper()
		values, err := store.Pending(owner)
		if err != nil || len(values) != 1 || values[0].Kind != georesource.GeoSite || values[0].FromHost == "" || values[0].TargetHost == "" {
			t.Fatalf("expected a real source challenge: %+v %v", values, err)
		}
		return values[0]
	}
	const once = "once"
	const remember = "remember"
	source := tls.URL + "/requested"
	blocked(source, 0)
	first := pending()
	if other, err := store.Pending("unrelated-profile"); err != nil || len(other) != 0 {
		t.Fatalf("another profile received this pending choice: %+v %v", other, err)
	}
	if _, err := store.Decide("unrelated-profile", first.ID, once); !errors.Is(err, georesource.ErrConsentStale) {
		t.Fatalf("wrong owner granted a transfer: %v", err)
	}
	if _, err := store.Decide(owner, first.ID, once); err != nil {
		t.Fatal(err)
	}
	if _, err := acquire(source); georesource.RuntimeCode(err) != "GEO_HTTP_RESPONSE_ERROR" || plaintext.Load() != 1 {
		t.Fatalf("the exact once grant did not enter one real transfer: %v", err)
	}
	blocked(source, 1)
	facts, err := store.Redirects(owner)
	if err != nil || len(facts) != 1 || !facts[0].Missing || facts[0].Grant != "once" || facts[0].SingleUseAvailable {
		t.Fatalf("the application needs the actual consumed permit and missing asset: %+v %v", facts, err)
	}
	if next, err := store.ChangeGrant(owner, pending().ID, remember); err != nil || next.Grant != remember || !next.Missing {
		t.Fatalf("grant receipt: %+v %v", next, err)
	}
	for range [2]int{} {
		if _, err := acquire(source); georesource.RuntimeCode(err) != "GEO_HTTP_RESPONSE_ERROR" {
			t.Fatalf("remembered permission failed after reopening: %v", err)
		}
	}
	if plaintext.Load() != 3 {
		t.Fatalf("unexpected remembered requests %d", plaintext.Load())
	}

	changed.Store(true)
	blocked(source, 3)
	replacement := pending()
	if replacement.ID == first.ID {
		t.Fatal("changed cleartext destination reused the original prompt")
	}
	if _, err := store.Decide(owner, first.ID, remember); !errors.Is(err, georesource.ErrConsentStale) {
		t.Fatalf("stale choice still accepted: %v", err)
	}
	if _, err := store.Decide(owner, replacement.ID, remember); err != nil {
		t.Fatal(err)
	}
	otherSource := tls.URL + "/another-configured-url"
	blocked(otherSource, 3)
	valid.Store(true)
	rule, err := acquire(source)
	if err != nil || plaintext.Load() != 4 {
		t.Fatalf("approved current source did not acquire: %v", err)
	}
	if matched, target := rule.Match(&C.Metadata{Host: "after.example"}, C.RuleMatchHelper{}); !matched || target != "REJECT" {
		t.Fatal("new Geo data was saved without becoming an actual matcher")
	}
	if _, err := store.Decide(owner, replacement.ID, once); !errors.Is(err, georesource.ErrConsentStale) {
		t.Fatalf("a previously shown dialog authorized an already adopted source: %v", err)
	}
	blocked(otherSource, 4)
	initialOrigin := pending()
	if _, err := store.Decide(owner, initialOrigin.ID, remember); err != nil {
		t.Fatal(err)
	}
	changedOrigin.Store(true)
	blocked(otherSource, 4)
	denied := pending()
	if denied.ID == initialOrigin.ID {
		t.Fatal("changed origin still used the same prompt")
	}
	if result, err := store.Decide(owner, denied.ID, "decline"); err != nil || result.Choice != "decline" {
		t.Fatalf("decline: %+v %v", result, err)
	}
	blocked(otherSource, 4)
	if next := pending(); next.Choice != "decline" {
		t.Fatalf("pending source opt-out did not survive reopening: %+v", next)
	}
}
