package validation_test

import (
	"testing"

	"github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/mobile/validation"
)

func TestBuildIdentityDescribesRunningMihomo(t *testing.T) {
	identity := validation.BuildIdentity()
	if identity.Name != "Mihomo" || identity.UpstreamRevision != "3f27ef39f8c96bbfbc8b0b9bb10f5c9ef60149d8" || identity.ABIVersion != 1 {
		t.Fatalf("unexpected core identity: %+v", identity)
	}
	if identity.Version != constant.Version || identity.Version == "" {
		t.Fatalf("version = %q, want the engine version %q", identity.Version, constant.Version)
	}
	if identity.SourceRevision != "development-unidentified" {
		t.Fatalf("unstamped core source = %q", identity.SourceRevision)
	}
}
