package validation_test

import (
	"testing"

	"github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/mobile/validation"
)

func TestBuildIdentityDescribesRunningMihomo(t *testing.T) {
	identity := validation.BuildIdentity()
	if identity.Name != "Mihomo" || identity.UpstreamRevision != "0455d0d28c4526937380505153e65a843d8612e8" || identity.ABIVersion != 1 {
		t.Fatalf("unexpected core identity: %+v", identity)
	}
	if identity.Version != constant.Version || identity.Version == "" {
		t.Fatalf("version = %q, want the engine version %q", identity.Version, constant.Version)
	}
	if identity.SourceRevision != "development-unidentified" {
		t.Fatalf("unstamped core source = %q", identity.SourceRevision)
	}
}
