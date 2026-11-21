package georesource_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/metacubex/mihomo/component/geodata/router"
	"github.com/metacubex/mihomo/mobile/georesource"
	"github.com/oschwald/maxminddb-golang"
	"google.golang.org/protobuf/proto"
)

func TestFourRealGeoFormatsSaveOnlyCompleteBytesOfTheSelectedType(t *testing.T) {
	root := t.TempDir()
	store, err := georesource.NewStore(root)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	site := siteData(t, "old.example")
	ip := ipData(t, "192.0.2.0")
	country := fixtureMMDB("sing-geoip", []byte{0x42, 'z', 'z'})
	asn := fixtureMMDB("GeoLite2-ASN", asnRecord())
	for _, fixture := range []struct {
		kind  georesource.Kind
		data  []byte
		wrong []byte
	}{
		{georesource.GeoIP, ip, site},
		{georesource.GeoSite, site, ip},
		{georesource.Country, country, asn},
		{georesource.ASN, asn, country},
	} {
		t.Run(string(fixture.kind), func(t *testing.T) {
			first, err := store.Import(ctx, fixture.kind, bytes.NewReader(fixture.data))
			if err != nil || first.Origin != "manual" || first.ByteLength != int64(len(fixture.data)) {
				t.Fatalf("manual record: %+v %v", first, err)
			}
			assertOriginal := func() {
				t.Helper()
				got, actual, err := store.Current(fixture.kind, "https://other.example/file")
				if err != nil || !bytes.Equal(actual, fixture.data) || got.Digest != first.Digest || got.Origin != first.Origin {
					t.Fatalf("prior selected bytes were changed: %+v %v", got, err)
				}
			}
			for _, invalid := range [][]byte{nil, {0xff, 0x02}, fixture.wrong} {
				if _, err := store.Import(ctx, fixture.kind, bytes.NewReader(invalid)); !errors.Is(err, georesource.ErrFormat) {
					t.Fatalf("wrong or missing %s bytes: %v", fixture.kind, err)
				}
				assertOriginal()
			}
			fail := io.MultiReader(bytes.NewReader(fixture.data), brokenInput{})
			if _, err := store.Import(ctx, fixture.kind, fail); !errors.Is(err, georesource.ErrRead) {
				t.Fatalf("partial read: %v", err)
			}
			cancelled, cancel := context.WithCancel(ctx)
			cancel()
			if _, err := store.Import(cancelled, fixture.kind, bytes.NewReader(fixture.data)); !errors.Is(err, context.Canceled) {
				t.Fatalf("cancelled transfer: %v", err)
			}
			assertOriginal()
		})
	}
	if err := os.Remove(filepath.Join(root, "staging")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "staging"), []byte("ordinary file obstructs staging"), 0o600); err != nil {
		t.Fatal(err)
	}
	newSite := siteData(t, "new.example")
	if _, err := store.Import(ctx, georesource.GeoSite, bytes.NewReader(newSite)); !errors.Is(err, georesource.ErrWrite) {
		t.Fatalf("real staging failure: %v", err)
	}
	_, actual, err := store.Current(georesource.GeoSite, "")
	if err != nil || !bytes.Equal(actual, site) {
		t.Fatal("staging failure destroyed original bytes")
	}
}

func TestPackageUpgradeAndMultipleCandidatesRetainExplicitManualCountry(t *testing.T) {
	root := t.TempDir()
	store, err := georesource.NewStore(root)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	asset := func(locale string) []byte { return fixtureMMDB("sing-geoip", append([]byte{0x42}, locale...)) }
	const defaultURL = "https://assets.example/country.mmdb"
	install := func(old *georesource.Store, data []byte) {
		t.Helper()
		if _, err := old.Seed(ctx, georesource.Country, defaultURL, georesource.Digest(data), bytes.NewReader(data)); err != nil {
			t.Fatal(err)
		}
	}
	assertCountry := func(old *georesource.Store, source, origin, want string) {
		t.Helper()
		version, raw, err := old.Current(georesource.Country, source)
		if err != nil || version.Origin != origin {
			t.Fatalf("wrong candidate: %+v %v", version, err)
		}
		reader, err := maxminddb.FromBytes(raw)
		if err != nil {
			t.Fatal(err)
		}
		defer reader.Close()
		var country string
		err = reader.Lookup(netip.MustParseAddr("192.0.2.1").AsSlice(), &country)
		if err != nil || country != want {
			t.Fatalf("actual reader found %q, expected %q: %v", country, want, err)
		}
	}
	install(store, asset("aa"))
	install(store, asset("bb"))
	assertCountry(store, defaultURL, "package", "bb")
	if _, _, err := store.Current(georesource.Country, "https://custom.example/country"); !errors.Is(err, georesource.ErrMissing) {
		t.Fatalf("unrelated configuration source borrowed package data: %v", err)
	}
	if _, err := store.Import(ctx, georesource.Country, bytes.NewReader(asset("zz"))); err != nil {
		t.Fatal(err)
	}
	for name, country := range map[string]string{"Country.mmdb": "xx", "geoip.metadb": "yy"} {
		if err := os.WriteFile(filepath.Join(root, name), asset(country), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	upgraded, err := georesource.NewStore(root)
	if err != nil {
		t.Fatal(err)
	}
	install(upgraded, asset("cc"))
	assertCountry(upgraded, defaultURL, "manual", "zz")
	assertCountry(upgraded, "https://custom.example/country", "manual", "zz")
}

type brokenInput struct{}

func (brokenInput) Read([]byte) (int, error) { return 0, fmt.Errorf("source failed mid-read") }

func siteData(t *testing.T, domain string) []byte {
	t.Helper()
	data, err := proto.Marshal(&router.GeoSiteList{Entry: []*router.GeoSite{{
		CountryCode: "TEST", Domain: []*router.Domain{{Type: router.Domain_Domain, Value: domain}},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func ipData(t *testing.T, address string) []byte {
	t.Helper()
	data, err := proto.Marshal(&router.GeoIPList{Entry: []*router.GeoIP{{
		CountryCode: "TEST", Cidr: []*router.CIDR{{Ip: netip.MustParseAddr(address).AsSlice(), Prefix: 24}},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func fixtureMMDB(databaseType string, record []byte) []byte {
	// A valid IPv4 tree with both entries referencing the enclosed record.
	data := append([]byte{0, 0, 17, 0, 0, 17}, make([]byte, 16)...)
	data = append(data, record...)
	data = append(data, []byte("\xab\xcd\xefMaxMind.com")...)
	data = append(data, 0xe7)
	str := func(value string) { data = append(data, byte(0x40|len(value))); data = append(data, value...) }
	number := func(key string, value byte) { str(key); data = append(data, 0xc1, value) }
	number("node_count", 1)
	number("record_size", 24)
	number("ip_version", 4)
	number("binary_format_major_version", 2)
	number("binary_format_minor_version", 0)
	str("database_type")
	str(databaseType)
	str("description")
	return append(data, 0xe0)
}

func asnRecord() []byte {
	const number = "autonomous_system_number"
	return append(append([]byte{0xe1, 0x40 | byte(len(number))}, number...), 0xc2, 0xfc, 0x00)
}
