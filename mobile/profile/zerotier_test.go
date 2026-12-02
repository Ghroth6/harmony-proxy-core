//go:build !no_zerotier

package profile_test

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/metacubex/mihomo/mobile/profile"
	zt "github.com/metacubex/zerotier-go"
)

func TestOwnedZeroTierPlanetPreparesFromTheSelectedReferenceDirectory(t *testing.T) {
	prepare, home := t.TempDir(), t.TempDir()
	identity, err := zt.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	planet := zt.World{Type: zt.WorldTypePlanet, ID: 0x1234, Timestamp: 1, UpdatesMustBeSignedBy: identity.PublicKey(),
		Roots: []zt.WorldRoot{{Identity: identity, Endpoints: []netip.AddrPort{netip.MustParseAddrPort("192.0.2.28:29993")}}}}
	payload, err := planet.AppendTo(nil, true)
	if err != nil {
		t.Fatal(err)
	}
	planet.Signature, err = identity.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	contents, err := planet.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	id := "configuration-owned-planet"
	ref := profile.ReferencedFileRoot(home, id)
	if err = os.MkdirAll(filepath.Join(ref, "planet"), 0700); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(ref, "planet", "fixture.planet"), contents, 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(ref, "corrupt.planet"), []byte{1, 2, 3}, 0600); err != nil {
		t.Fatal(err)
	}
	config := "proxies: [{name: scoped, type: zerotier, network: ff0000ffff000000, planet: planet/fixture.planet}]\nrules: ['MATCH,scoped']\n"
	for _, tc := range []struct{ name, input, owner, code string }{
		{"owned", config, id, ""},
		{"ordinary-options", strings.Replace(config, "planet/fixture.planet", "planet/fixture.planet, low-bandwidth: true, encrypted-hello: true", 1), id, ""},
		{"relay-underscore", strings.Replace(config, "planet/fixture.planet", "planet/fixture.planet, TCP_FALLBACK_MODE: auto", 1), id, "PROFILE_ZEROTIER_TRANSPORT_DEFERRED"},
		{"other", config, "configuration-unrelated", "PROFILE_ZEROTIER_PLANET_UNAVAILABLE"},
		{"escape", strings.Replace(config, "planet/fixture.planet", "../fixture.planet", 1), id, "PROFILE_ZEROTIER_PLANET_INVALID"},
		{"missing", strings.Replace(config, "planet/fixture.planet", "missing.planet", 1), id, "PROFILE_ZEROTIER_PLANET_UNAVAILABLE"},
		{"corrupt", strings.Replace(config, "planet/fixture.planet", "corrupt.planet", 1), id, "PROFILE_ZEROTIER_PLANET_INVALID"},
		{"default", strings.Replace(config, ", planet: planet/fixture.planet", "", 1), id, "PROFILE_ZEROTIER_PLANET_REQUIRED"},
		{"controller", strings.Replace(config, "ff0000ffff000000", "0123456789abcdef", 1), id, ""},
		{"invalid-ad-hoc-ports", strings.Replace(config, "ff0000ffff000000", "ffffff0000000000", 1), id, "PROFILE_ADAPTER_DEFERRED"},
		{"public-relay", strings.Replace(config, "planet/fixture.planet", "planet/fixture.planet, tcp-fallback-mode: auto", 1), id, "PROFILE_ZEROTIER_TRANSPORT_DEFERRED"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			scope := profile.MaterialScope{RuntimeHome: home, ConfigurationID: tc.owner}
			receipt := profile.PrepareScoped(tc.name, []byte(tc.input), prepare, scope)
			if receipt.Code != tc.code || (receipt.State == "ready") != (tc.code == "") {
				t.Fatalf("unexpected scoped planet receipt: %+v", receipt)
			}
			scratch, err := os.ReadDir(prepare)
			if err != nil || len(scratch) != 0 {
				t.Fatalf("precheck left preparation material: %v, %v", scratch, err)
			}
		})
	}
	if receipt := profile.Prepare("legacy", []byte(config), prepare); receipt.State != "deferred" {
		t.Fatalf("unscoped precheck accepted a planet: %+v", receipt)
	}
}
