package profile

import (
	"net/url"
	"path/filepath"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/metacubex/mihomo/config"
	P "github.com/metacubex/mihomo/constant/provider"
	RC "github.com/metacubex/mihomo/rules/common"
)

// RuleResourceDeferral bounds the inputs used by the mobile rule owner.
// The parser still validates declaration fields and builds the strategies.
func RuleResourceDeferral(raw *config.RawConfig) string {
	for name, entry := range raw.RuleProvider {
		if name == "" || len(name) > 256 || !utf8.ValidString(name) || strings.ContainsFunc(name, unicode.IsControl) ||
			textField(entry, "path-in-bundle") != "" {
			return "PROFILE_RESOURCE_DEFERRED"
		}
		behavior, err := P.ParseBehavior(textField(entry, "behavior"))
		if err != nil {
			return "PROFILE_RESOURCE_DEFERRED"
		}
		if interval, exists := entry["interval"]; exists {
			seconds, ok := interval.(int)
			if !ok || seconds < 0 || int64(seconds) > int64(time.Duration(1<<63-1)/time.Second) {
				return "PROFILE_RESOURCE_DEFERRED"
			}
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
		if behavior == P.Classical && rulePayloadUsesOtherResources(entry["payload"]) {
			return "PROFILE_RESOURCE_DEFERRED"
		}
	}
	return ""
}

func rulePayloadUsesOtherResources(payload any) bool {
	usesResource := func(line string) bool {
		kind, _, _, _ := RC.ParseRulePayload(line, false)
		return config.RuleRequiresResource(kind) && !config.IsGeoRule(kind)
	}
	switch lines := payload.(type) {
	case []string:
		for _, line := range lines {
			if usesResource(line) {
				return true
			}
		}
	case []any:
		for _, value := range lines {
			if line, ok := value.(string); ok && usesResource(line) {
				return true
			}
		}
	}
	return false
}
