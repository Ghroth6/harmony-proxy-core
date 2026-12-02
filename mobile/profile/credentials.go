package profile

import (
	"encoding/pem"
	"errors"
	"strings"

	"github.com/metacubex/mihomo/common/structure"
	"github.com/metacubex/mihomo/config"
)

var errCredentialScope = errors.New("outbound credential is not available in this configuration")

// BindOutboundCredentials resolves declared files before activation and binds
// the same read-only owner to future provider updates after their overrides.
// Upstream adapters receive PEM data and cannot re-open a path on a later dial.
func BindOutboundCredentials(raw *config.RawConfig, scope MaterialScope) string {
	for _, proxy := range raw.Proxy {
		if err := bindCredentials(proxy, scope); err != nil {
			return "PROFILE_ADAPTER_DEFERRED"
		}
	}
	raw.MobileProviderAdmission = managedProviderCredentials(scope)
	return ""
}

func managedProviderCredentials(scope MaterialScope) func(map[string]any) error {
	return func(proxy map[string]any) error {
		if err := providerOutboundAdmission(proxy); err != nil {
			return err
		}
		if err := bindCredentials(proxy, scope); err != nil {
			return errProviderOutboundDeferred
		}
		return nil
	}
}

func bindCredentials(proxy map[string]any, scope MaterialScope) error {
	switch proxy["type"] {
	case "ssh":
		return bindPEM(proxy, "private-key", scope)
	case "ss":
		switch textField(proxy, "plugin") {
		case "gost-plugin", "v2ray-plugin", "shadow-tls":
			return bindNestedPair(proxy, scope, "plugin-opts")
		}
	case "snell":
		return bindNestedPair(proxy, scope, "obfs-opts")
	case "vless":
		if err := bindNestedPair(proxy, scope, "xhttp-opts", "download-settings"); err != nil {
			return err
		}
		return bindPair(proxy, scope)
	case "hysteria2":
		if err := bindNestedPair(proxy, scope, "realm-opts"); err != nil {
			return err
		}
		return bindPair(proxy, scope)
	case "http", "socks5":
		var options struct {
			TLS bool `proxy:"tls,omitempty"`
		}
		if proxyDecoder().Decode(proxy, &options) == nil && options.TLS {
			return bindPair(proxy, scope)
		}
	case "vmess", "trojan", "hysteria", "tuic", "anytls", "gost-relay", "trusttunnel":
		return bindPair(proxy, scope)
	}
	return nil
}

func bindNestedPair(proxy map[string]any, scope MaterialScope, path ...string) error {
	for _, name := range path {
		key, ok := credentialField(proxy, name)
		if !ok {
			return errCredentialScope
		}
		if key == "" || proxy[key] == nil {
			return nil
		}
		nested, ok := proxy[key].(map[string]any)
		if !ok {
			return errCredentialScope
		}
		proxy = nested
	}
	return bindPair(proxy, scope)
}

func bindPair(fields map[string]any, scope MaterialScope) error {
	if err := bindPEM(fields, "certificate", scope); err != nil {
		return err
	}
	return bindPEM(fields, "private-key", scope)
}

// Match the owning decoder's exact spelling first. Ambiguous aliases can
// otherwise select different values when the decoder iterates the map again.
func credentialField(fields map[string]any, name string) (string, bool) {
	if _, ok := fields[name]; ok {
		return name, true
	}
	var found string
	for key := range fields {
		if !strings.EqualFold(structure.DefaultKeyReplacer.Replace(key), name) {
			continue
		}
		if found != "" {
			return "", false
		}
		found = key
	}
	return found, true
}

func bindPEM(fields map[string]any, name string, scope MaterialScope) error {
	key, ok := credentialField(fields, name)
	if !ok {
		return errCredentialScope
	}
	if key == "" || fields[key] == nil || fields[key] == "" {
		return nil
	}
	value, ok := fields[key].(string)
	if !ok {
		return errCredentialScope
	}
	valid := func(value string) bool {
		block, _ := pem.Decode([]byte(value))
		if block == nil {
			return false
		}
		if name == "certificate" {
			return block.Type == "CERTIFICATE"
		}
		return strings.HasSuffix(block.Type, "PRIVATE KEY")
	}
	if valid(value) {
		return nil
	}
	for strings.HasPrefix(value, "./") {
		value = strings.TrimPrefix(value, "./")
	}
	if !validReferencePath(value) {
		return errCredentialScope
	}
	// This is the application's per-file import limit.
	data, err := readMaterialReference(scope, value, 32<<20)
	if err != nil || !valid(string(data)) {
		return errCredentialScope
	}
	fields[key] = string(data)
	return nil
}
