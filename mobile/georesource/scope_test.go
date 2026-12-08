package georesource_test

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/geodata/router"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/mobile/georesource"
	"google.golang.org/protobuf/proto"
)

func TestFirstRequiredGeoFetchesOnlyMissingSourceAndCanReplaceTheRealMatcher(t *testing.T) {
	old := siteData(t, "first.example")
	next := siteData(t, "second.example")
	var calls, unneeded atomic.Int32
	var fail atomic.Bool
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/site" {
			unneeded.Add(1)
			http.NotFound(w, r)
			return
		}
		calls.Add(1)
		if fail.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Write(old)
	}))
	defer source.Close()
	storeRoot := t.TempDir()
	store, err := georesource.NewStore(storeRoot)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	settings := georesource.Settings{Loader: "standard", Matcher: "succinct",
		Sources: map[georesource.Kind]string{georesource.GeoSite: source.URL + "/site", georesource.ASN: source.URL + "/asn"}}
	scope, err := georesource.NewScope(ctx, storeRoot, settings)
	if err != nil {
		t.Fatal(err)
	}
	defer scope.Close()
	parse := georesource.Parser(scope, false)
	structural := georesource.Parser(nil, false)
	if _, err := structural("GEOSITE", "TEST", "REJECT", nil, nil); err != nil || calls.Load() != 0 {
		t.Fatal("candidate check triggered resource acquisition")
	}
	fail.Store(true)
	if _, err := parse("GEOSITE", "TEST", "REJECT", nil, nil); err == nil {
		t.Fatal("failure status supplied data")
	}
	if _, _, err := store.Current(georesource.GeoSite, source.URL+"/site"); !errors.Is(err, georesource.ErrMissing) {
		t.Fatalf("failed acquisition was published: %v", err)
	}
	fail.Store(false)
	rule, err := parse("GEOSITE", "TEST", "REJECT", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	matches := func(domain string) bool {
		hit, target := rule.Match(&C.Metadata{Host: domain}, C.RuleMatchHelper{})
		return hit && target == "REJECT"
	}
	if calls.Load() != 2 || unneeded.Load() != 0 || !matches("a.first.example") || matches("second.example") {
		t.Fatal("first acquisition did not build the expected matcher")
	}
	second, err := georesource.NewScope(ctx, storeRoot, settings)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	secondRule, err := georesource.Parser(second, false)("GEOSITE", "TEST", "DIRECT", nil, nil)
	if err != nil || calls.Load() != 2 {
		t.Fatal("re-open re-acquired an available resource", err)
	}
	imported, err := store.Import(ctx, georesource.GeoSite, bytes.NewReader(next))
	if err != nil {
		t.Fatal(err)
	}
	if applied := scope.Adopt(georesource.GeoSite, imported.Digest); applied.State != "applied" || applied.Asset != imported {
		t.Fatalf("actual adopted version: %+v", applied)
	}
	if matches("first.example") || !matches("b.second.example") {
		t.Fatal("existing active rule did not change source bytes")
	}
	if hit, _ := secondRule.Match(&C.Metadata{Host: "second.example"}, C.RuleMatchHelper{}); hit {
		t.Fatal("adoption changed another scope's matcher")
	}
	distinct, err := proto.Marshal(&router.GeoSiteList{Entry: []*router.GeoSite{{
		CountryCode: "OTHER", Domain: []*router.Domain{{Type: router.Domain_Domain, Value: "mismatch.example"}},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	badForCurrent, err := store.Import(ctx, georesource.GeoSite, bytes.NewReader(distinct))
	if err != nil {
		t.Fatal(err)
	}
	if result := scope.Adopt(georesource.GeoSite, badForCurrent.Digest); result.State != "failed" || !matches("second.example") {
		t.Fatalf("failed replacement retired the old matcher: %+v", result)
	}
	if result := scope.Adopt(georesource.GeoSite, imported.Digest); result.Code != "GEO_SAVED_VERSION_CHANGED" {
		t.Fatalf("old saved version was re-adopted: %+v", result)
	}
}

func TestRestoreManualKeepsOtherKindsAndSwitchesOnlyAfterFallbackIsUsable(t *testing.T) {
	root := t.TempDir()
	store, err := georesource.NewStore(root)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	const source = "https://geo.example/site"
	manual, err := store.Import(ctx, georesource.GeoSite, bytes.NewReader(siteData(t, "manual.example")))
	if err != nil {
		t.Fatal(err)
	}
	other, err := store.Import(ctx, georesource.GeoIP, bytes.NewReader(ipData(t, "192.0.2.0")))
	if err != nil {
		t.Fatal(err)
	}
	settings := georesource.Settings{Loader: "standard", Matcher: "succinct", PackagedSources: []georesource.Kind{georesource.GeoSite},
		Sources: map[georesource.Kind]string{georesource.GeoSite: source}}
	scope, err := georesource.NewScope(ctx, root, settings)
	if err != nil {
		t.Fatal(err)
	}
	defer scope.Close()
	rule, err := georesource.Parser(scope, false)("GEOSITE", "TEST", "REJECT", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	match := func(host string) bool { ok, _ := rule.Match(&C.Metadata{Host: host}, C.RuleMatchHelper{}); return ok }
	if origins := scope.LoadedOrigins(); len(origins) != 1 || origins[0].Kind != georesource.GeoSite || origins[0].Origin != "manual" {
		t.Fatalf("only the actual GeoSite matcher is loaded: %+v", origins)
	}
	if _, err = store.Restore(ctx, georesource.GeoSite, manual.Digest); !errors.Is(err, georesource.ErrRunChanged) {
		t.Fatalf("unconnected UI touched active matcher: %v", err)
	}
	if got := scope.Restore(georesource.GeoSite, manual.Digest); got.Code != "GEO_FALLBACK_MISSING" ||
		!got.CanSeedPackage || !match("manual.example") {
		t.Fatalf("missing fallback: %+v", got)
	}
	bad, err := proto.Marshal(&router.GeoSiteList{Entry: []*router.GeoSite{{CountryCode: "OTHER", Domain: []*router.Domain{{Type: router.Domain_Domain, Value: "other.example"}}}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = store.SeedFallback(ctx, georesource.GeoSite, source, georesource.Digest(bad), bytes.NewReader(bad)); err != nil {
		t.Fatal(err)
	}
	if got := scope.Restore(georesource.GeoSite, manual.Digest); got.Code != georesource.ErrMatcher.Error() || !match("manual.example") {
		t.Fatalf("incompatible fallback: %+v", got)
	}
	good := siteData(t, "fallback.example")
	fallback, err := store.SeedFallback(ctx, georesource.GeoSite, source, georesource.Digest(good), bytes.NewReader(good))
	if err != nil || fallback.Origin != "package" {
		t.Fatalf("hidden fallback: %+v %v", fallback, err)
	}
	if got := scope.Restore(georesource.GeoSite, georesource.Digest(nil)); got.Code != "GEO_SAVED_VERSION_CHANGED" {
		t.Fatalf("stale remove: %+v", got)
	}
	if got := scope.Restore(georesource.GeoSite, manual.Digest); got.State != "applied" || got.Asset != fallback || !match("fallback.example") || match("manual.example") {
		t.Fatalf("real matcher: %+v", got)
	}
	if got := scope.Restore(georesource.GeoSite, manual.Digest); got.Code != "GEO_MISSING" || got.CanSeedPackage {
		t.Fatalf("missing saved file was reported as missing fallback: %+v", got)
	}
	if origins := scope.LoadedOrigins(); len(origins) != 1 || origins[0].Kind != georesource.GeoSite || origins[0].Origin != "package" {
		t.Fatalf("restored matcher provenance: %+v", origins)
	}
	reopened, err := georesource.NewStore(root)
	if err != nil {
		t.Fatal(err)
	}
	if got, _, err := reopened.Current(georesource.GeoSite, source); err != nil || got != fallback {
		t.Fatalf("reopen: %+v %v", got, err)
	}
	if got, _, err := reopened.Current(georesource.GeoIP, ""); err != nil || got != other {
		t.Fatalf("other category changed: %+v %v", got, err)
	}
	if err := scope.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := reopened.Restore(ctx, georesource.GeoSite, manual.Digest); !errors.Is(err, georesource.ErrMissing) {
		t.Fatalf("repeat: %v", err)
	}
	if got, err := reopened.Restore(ctx, georesource.GeoIP, other.Digest); err != nil || got != other {
		t.Fatalf("offline restore: %+v %v", got, err)
	}
}

func TestFileRestoreConsultsTheLiveReaderInAnotherProcess(t *testing.T) {
	const rootKey = "CLASHOH_TEST_GEO_LEASE_ROOT"
	ctx := context.Background()
	if root := os.Getenv(rootKey); root != "" {
		store, err := georesource.NewStore(root)
		if err != nil {
			t.Fatal(err)
		}
		_, err = store.Restore(ctx, georesource.GeoSite, os.Getenv("CLASHOH_TEST_GEO_DIGEST"))
		if os.Getenv("CLASHOH_TEST_GEO_BUSY") == "yes" {
			if !errors.Is(err, georesource.ErrRunChanged) {
				t.Fatalf("live storage was changed: %v", err)
			}
		} else if err != nil {
			t.Fatal(err)
		}
		return
	}
	root := t.TempDir()
	store, err := georesource.NewStore(root)
	if err != nil {
		t.Fatal(err)
	}
	manual, err := store.Import(ctx, georesource.GeoSite, bytes.NewReader(siteData(t, "retained.example")))
	if err != nil {
		t.Fatal(err)
	}
	scope, err := georesource.NewScope(ctx, root, georesource.Settings{Loader: "standard", Matcher: "succinct"})
	if err != nil {
		t.Fatal(err)
	}
	defer scope.Close()
	if _, err = georesource.Parser(scope, false)("GEOSITE", "TEST", "DIRECT", nil, nil); err != nil {
		t.Fatal(err)
	}
	testBin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(rootKey, root)
	t.Setenv("CLASHOH_TEST_GEO_DIGEST", manual.Digest)
	check := func(busy string) {
		t.Helper()
		t.Setenv("CLASHOH_TEST_GEO_BUSY", busy)
		cmd := exec.Command(testBin, "-test.run=^TestFileRestoreConsultsTheLiveReaderInAnotherProcess$")
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("other process: %s: %v", output, err)
		}
	}
	check("yes")
	if err = scope.Close(); err != nil {
		t.Fatal(err)
	}
	check("no")
}

func TestGeoIPAndBothMMDBReadersConsumeSelectedContent(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	store, err := georesource.NewStore(root)
	if err != nil {
		t.Fatal(err)
	}
	install := func(kind georesource.Kind, body []byte) georesource.Asset {
		t.Helper()
		entry, err := store.Import(ctx, kind, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		return entry
	}
	for _, item := range []struct {
		kind georesource.Kind
		body []byte
	}{
		{georesource.GeoIP, ipData(t, "192.0.2.0")},
		{georesource.Country, fixtureMMDB("sing-geoip", []byte{0x42, 'z', 'z'})},
		{georesource.ASN, fixtureMMDB("GeoLite2-ASN", asnRecord())},
	} {
		install(item.kind, item.body)
	}
	scope, err := georesource.NewScope(ctx, root, georesource.Settings{Loader: "standard"})
	if err != nil {
		t.Fatal(err)
	}
	defer scope.Close()
	for _, item := range []struct {
		kind, selector string
		protobuf       bool
	}{
		{"GEOIP", "TEST", true},
		{"GEOIP", "ZZ", false},
		{"IP-ASN", "64512", false},
	} {
		rule, err := georesource.Parser(scope, item.protobuf)(item.kind, item.selector, "REJECT", []string{"no-resolve"}, nil)
		if err != nil {
			t.Fatal(err)
		}
		metadata := &C.Metadata{DstIP: netip.MustParseAddr("192.0.2.1")}
		match, target := rule.Match(metadata, C.RuleMatchHelper{})
		if !match || target != "REJECT" {
			t.Fatalf("actual %s lookup for %s evaluated %t/%q", item.kind, item.selector, match, target)
		}
		if item.selector == "ZZ" {
			imported := install(georesource.Country, fixtureMMDB("sing-geoip", []byte{0x42, 'x', 'x'}))
			result := scope.Adopt(georesource.Country, imported.Digest)
			match, _ := rule.Match(metadata, C.RuleMatchHelper{})
			if result.State != "applied" || match {
				t.Fatal("MMDB reader did not actually change")
			}
		}
	}
	unused := install(georesource.GeoSite, siteData(t, "unused.example"))
	if receipt := scope.Adopt(georesource.GeoSite, unused.Digest); receipt.State != "unused" {
		t.Fatalf("unused database import was treated as active: %+v", receipt)
	}
}

func TestLoadedOriginsKeepsCommittedReadersDuringAnotherAcquisition(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	store, err := georesource.NewStore(root)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Import(ctx, georesource.GeoSite, bytes.NewReader(siteData(t, "known.example"))); err != nil {
		t.Fatal(err)
	}
	started, resume := make(chan struct{}), make(chan struct{})
	ip := ipData(t, "192.0.2.0")
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-resume
		w.Write(ip)
	}))
	defer origin.Close()
	scope, err := georesource.NewScope(ctx, root, georesource.Settings{Loader: "standard", Matcher: "succinct",
		Sources: map[georesource.Kind]string{georesource.GeoIP: origin.URL}})
	if err != nil {
		t.Fatal(err)
	}
	defer scope.Close()
	defer close(resume)
	parse := georesource.Parser(scope, true)
	if _, err := parse("GEOSITE", "TEST", "REJECT", nil, nil); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := parse("GEOIP", "TEST", "REJECT", nil, nil)
		done <- err
	}()
	select {
	case <-started:
	case err := <-done:
		t.Fatalf("acquisition never reached the server: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("acquisition never reached the server")
	}
	observed := make(chan []georesource.LoadedOrigin, 1)
	go func() { observed <- scope.LoadedOrigins() }()
	want := []georesource.LoadedOrigin{{Kind: georesource.GeoSite, Origin: "manual"}}
	select {
	case fromScope := <-observed:
		if !slices.Equal(fromScope, want) {
			t.Errorf("committed origins disappeared during acquisition: %+v", fromScope)
		}
	case <-time.After(time.Second):
		t.Error("origin read blocked behind acquisition")
	}
}
