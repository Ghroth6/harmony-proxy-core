package profile

import (
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/metacubex/mihomo/config"
)

// ProxyResourceDeferral admits declarations whose initial parse does not need
// an external file or transport. The owned runtime initializes those sources.
func ProxyResourceDeferral(raw *config.RawConfig) string {
	for name, declaration := range raw.ProxyProvider {
		if name == "" || len(name) > 256 || !utf8.ValidString(name) || strings.ContainsFunc(name, unicode.IsControl) {
			return "PROFILE_RESOURCE_DEFERRED"
		}
		entry, valid := providerFields(declaration)
		if !valid || !validProviderInterval(entry["interval"]) {
			return "PROFILE_RESOURCE_DEFERRED"
		}
		switch textField(entry, "type") {
		case "file":
			path := textField(entry, "path")
			if !filepath.IsLocal(path) || filepath.Clean(path) == "." {
				return "PROFILE_RESOURCE_DEFERRED"
			}
		case "http":
			target, err := url.Parse(textField(entry, "url"))
			if err != nil || target.Hostname() == "" || target.Opaque != "" ||
				(target.Scheme != "http" && target.Scheme != "https") {
				return "PROFILE_RESOURCE_DEFERRED"
			}
		case "inline":
		default:
			return "PROFILE_RESOURCE_DEFERRED"
		}
		if !safePayload(entry) {
			return "PROFILE_RESOURCE_DEFERRED"
		}
	}
	return ""
}

func safePayload(entry map[string]any) bool {
	payload, exists := entry["payload"]
	if !exists {
		return true
	}
	rows, ok := payload.([]any)
	if !ok {
		return false
	}
	if override, ok := entry["override"].(map[string]any); ok {
		normalized, valid := providerFields(override)
		if _, canChangeArbitraryFields := normalized["override-expr"]; !valid || canChangeArbitraryFields {
			return false
		}
	}
	proxies := make([]map[string]any, 0, len(rows))
	for _, item := range rows {
		proxy, ok := item.(map[string]any)
		if !ok {
			return false
		}
		proxies = append(proxies, proxy)
	}
	return proxyConstructorDeferral(proxies, false) == ""
}

// The upstream structure decoder matches provider schema fields ignoring case.
func providerFields(declaration map[string]any) (map[string]any, bool) {
	normalized := make(map[string]any, len(declaration))
	for key, value := range declaration {
		field := strings.ToLower(key)
		if _, duplicate := normalized[field]; duplicate {
			return nil, false
		}
		normalized[field] = value
	}
	return normalized, true
}

func validProviderInterval(field any) bool {
	var interval int64
	switch value := field.(type) {
	case nil:
		return true
	case int:
		interval = int64(value)
	case string:
		var err error
		interval, err = strconv.ParseInt(value, 0, 64)
		if err != nil {
			return false
		}
	default:
		return false
	}
	return interval >= 0 && interval <= int64(time.Duration(1<<63-1)/time.Second)
}

// ReferencedFileRoot is the stable per-configuration directory shared with
// ordinary file import. HTTP cache records live outside it.
func ReferencedFileRoot(home, configurationID string) string {
	digest := sha256.Sum256([]byte(configurationID))
	return filepath.Join(home, "profile-resources", hex.EncodeToString(digest[:]), "providers")
}

// BindReferencedFile resolves the file declaration against the app's saved
// configuration tree. Upstream parsing retains its regular file checks.
func BindReferencedFile(root string, entry map[string]any) bool {
	for field, value := range entry {
		if strings.EqualFold(field, "path") {
			name, ok := value.(string)
			if !ok || !filepath.IsLocal(name) || filepath.Clean(name) == "." {
				return false
			}
			entry[field] = filepath.Join(root, name)
			return true
		}
	}
	return false
}
