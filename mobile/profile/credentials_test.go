package profile_test

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/metacubex/mihomo/component/ca"
	"github.com/metacubex/mihomo/config"
	"github.com/metacubex/mihomo/mobile/profile"
)

func TestScopedTLSFilesAreReadOnlyFromTheSelectedConfiguration(t *testing.T) {
	home, scratch := t.TempDir(), t.TempDir()
	const owner = "saved-choice"
	root := profile.ReferencedFileRoot(home, owner)
	if err := os.MkdirAll(root, 0700); err != nil {
		t.Fatal(err)
	}
	cert, key, _, err := ca.NewRandomTLSKeyPair(ca.KeyPairTypeP256)
	if err != nil {
		t.Fatal(err)
	}
	for name, contents := range map[string]string{"client.pem": cert, "key.pem": key} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
	}
	t.Run("symbolic link", func(t *testing.T) {
		outside := filepath.Join(t.TempDir(), "unowned.pem")
		if err := os.WriteFile(outside, []byte(key), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(root, "linked.pem")); err != nil {
			t.Skipf("cannot create test symlink: %v", err)
		}
		raw, err := profile.DecodeRuntime([]byte("proxies: [{name: remote, type: ssh, server: 127.0.0.1, port: 1, username: fixture, private-key: linked.pem}]"))
		if err != nil {
			t.Fatal(err)
		}
		if profile.BindOutboundCredentials(raw, profile.MaterialScope{RuntimeHome: home, ConfigurationID: owner}) == "" {
			t.Fatal("followed an unowned credential symlink")
		}
	})
	const declared = "proxies: [{name: node, type: http, server: 127.0.0.1, port: 443, tls: true, certificate: %q, PRIVATE_KEY: key.pem}]"
	for _, tc := range []struct {
		id, file string
		ready    bool
	}{
		{owner, "client.pem", true}, {owner, "./client.pem", true}, {"different-owner", "client.pem", false},
		{owner, "../client.pem", false}, {owner, filepath.Join(root, "client.pem"), false},
	} {
		scope := profile.MaterialScope{RuntimeHome: home, ConfigurationID: tc.id}
		input := []byte(fmt.Sprintf(declared, tc.file))
		got := profile.PrepareScoped("credential", input, scratch, scope)
		if (got.State == "ready") != tc.ready {
			t.Fatalf("prepare %s: %s/%s", tc.file, got.State, got.Code)
		}
		raw, err := profile.DecodeRuntime(input)
		if err != nil {
			t.Fatal(err)
		}
		code := profile.BindOutboundCredentials(raw, scope)
		if (code == "") != tc.ready {
			t.Fatalf("runtime admission %s: %s", tc.file, code)
		}
		if tc.ready {
			if raw.Proxy[0]["certificate"] != cert || raw.Proxy[0]["PRIVATE_KEY"] != key {
				t.Fatal("runtime retained a mutable file path")
			}
			parsed, err := config.ParseRawConfig(raw)
			if err != nil {
				t.Fatal(err)
			}
			if err = profile.ReleaseParsed(parsed); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestProviderAndNestedCredentialsKeepTheirOwnersAndDialHeaders(t *testing.T) {
	home := t.TempDir()
	const owner = "provider-owner"
	root := profile.ReferencedFileRoot(home, owner)
	if err := os.MkdirAll(root, 0700); err != nil {
		t.Fatal(err)
	}
	cert, key, _, err := ca.NewRandomTLSKeyPair(ca.KeyPairTypeP256)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "key.pem"), []byte(key), 0600); err != nil {
		t.Fatal(err)
	}
	raw, err := profile.DecodeRuntime([]byte("rules: ['MATCH,DIRECT']"))
	if err != nil {
		t.Fatal(err)
	}
	if code := profile.BindOutboundCredentials(raw, profile.MaterialScope{RuntimeHome: home, ConfigurationID: owner}); code != "" {
		t.Fatal(code)
	}
	nested := map[string]any{"certificate": cert, "private_key": "key.pem"}
	headers := map[string]any{"private-key": "an-http-header"}
	row := map[string]any{"type": "vless", "network": "xhttp", "xhttp_opts": map[string]any{"download-settings": nested, "headers": headers}}
	if err := raw.MobileProviderAdmission(row); err != nil || nested["private_key"] != key || headers["private-key"] != "an-http-header" {
		t.Fatal("provider did not bind the download credentials separately from headers")
	}
	if err := raw.MobileProviderAdmission(map[string]any{"type": "ssh", "private-key": "../key.pem"}); err == nil {
		t.Fatal("provider admitted an unowned SSH key")
	}
	if err := raw.MobileProviderAdmission(map[string]any{"type": "wireguard", "private-key": "not-a-filename"}); err != nil {
		t.Fatal("raw WireGuard key treated as a credential file")
	}
}

func TestMismatchedCredentialSnapshotsDoNotFallBackToFileNames(t *testing.T) {
	cert, _, _, err := ca.NewRandomTLSKeyPair(ca.KeyPairTypeP256)
	if err != nil {
		t.Fatal(err)
	}
	_, key, _, err := ca.NewRandomTLSKeyPair(ca.KeyPairTypeP256)
	if err != nil {
		t.Fatal(err)
	}
	_, err = ca.NewTLSKeyPairLoader(cert, key)
	if err == nil || strings.Contains(err.Error(), "BEGIN ") || strings.Contains(err.Error(), "path error") {
		t.Fatal("invalid inline certificate pair triggered filename fallback")
	}
}
