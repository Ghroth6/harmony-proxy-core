//go:build with_gvisor

package vpntun_test

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/metacubex/mihomo/component/geodata/router"
	"github.com/metacubex/mihomo/mobile/georesource"
	"github.com/metacubex/mihomo/mobile/protection"
	"github.com/metacubex/mihomo/mobile/vpntun"
	"google.golang.org/protobuf/proto"
)

func TestGeoImportChangesActualFixedProxyMatchingWithoutRestart(t *testing.T) {
	home := vpnTestHome(t)
	if home == "" {
		return
	}
	data := func(domain string) []byte {
		t.Helper()
		value, err := proto.Marshal(&router.GeoSiteList{Entry: []*router.GeoSite{{
			CountryCode: "TEST", Domain: []*router.Domain{{Type: router.Domain_Domain, Value: domain}},
		}}})
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	var first, ignored atomic.Int32
	baseline := data("first.example")
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/required" {
			ignored.Add(1)
			w.WriteHeader(500)
			return
		}
		first.Add(1)
		w.Write(baseline)
	}))
	defer source.Close()
	destination := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "passed:"+r.Host)
	}))
	defer destination.Close()
	port, udp := mixedPortFixture(t)
	defer udp.Close()
	config := []byte(fmt.Sprintf(`mode: rule
port: %d
geox-url:
  geosite: %s/required
  asn: %s/unneeded
hosts:
  first.example: 127.0.0.1
  second.example: 127.0.0.1
rules: ['GEOSITE,TEST,REJECT', 'MATCH,DIRECT']
`, port.Port, source.URL, source.URL))
	publishTestNetwork(t, 1)
	var gate protection.Gate
	if gate.InstallDialerHook() != protection.Success {
		t.Fatal("install socket gate")
	}
	engine := vpntun.NewEngine(&gate)
	t.Cleanup(func() { engine.Stop(1) })
	const identity = "geo-fixture"
	options := vpntun.ProxyOptions{Home: home, NetworkGeneration: 1, ConfigurationID: identity}
	if start := engine.StartProxy(1, config, options); start.State != "running" {
		t.Fatalf("real Geo startup: %+v", start)
	}
	if first.Load() != 1 || ignored.Load() != 0 {
		t.Fatalf("requested unused or duplicate Geo source: %d/%d", first.Load(), ignored.Load())
	}
	oldURL := strings.Replace(destination.URL, "127.0.0.1", "first.example", 1)
	newURL := strings.Replace(destination.URL, "127.0.0.1", "second.example", 1)
	assertRejectedThroughHTTP(t, port, oldURL)
	queryProxy(t, "http", port, newURL, "passed:"+strings.TrimPrefix(newURL, "http://"))

	store, err := georesource.NewStore(filepath.Join(home, "geo-resources"))
	if err != nil {
		t.Fatal(err)
	}
	saved, err := store.Import(context.Background(), georesource.GeoSite, bytes.NewReader(data("second.example")))
	if err != nil {
		t.Fatal(err)
	}
	request := vpntun.GeoAdoptRequest{Generation: 1, ProfileRevision: 1, ConfigurationID: identity, Kind: saved.Kind, Digest: saved.Digest}
	old := request
	old.ProfileRevision++
	if result := engine.AdoptGeo(old); result.Code != "GEO_RUN_CHANGED" {
		t.Fatalf("stale adoption: %+v", result)
	}
	if result := engine.AdoptGeo(request); result.State != "applied" || result.Asset != saved {
		t.Fatalf("live adoption: %+v", result)
	}
	queryProxy(t, "http", port, oldURL, "passed:"+strings.TrimPrefix(oldURL, "http://"))
	assertRejectedThroughHTTP(t, port, newURL)
	if live := engine.Query(1); live.State != "running" || first.Load() != 1 || ignored.Load() != 0 {
		t.Fatalf("adoption restarted or downloaded: %+v", live)
	}
}
