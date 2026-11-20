package profile

import (
	"strings"

	"github.com/metacubex/mihomo/common/orderedmap"
	"github.com/metacubex/mihomo/config"
	C "github.com/metacubex/mihomo/constant"
	RC "github.com/metacubex/mihomo/rules/common"
)

// ParseDeferral describes which upstream parse paths still need an isolated
// resource or owned-worker contract. Those inputs remain valid candidates for
// later preparation and must not be classified as invalid here.
func ParseDeferral(raw *config.RawConfig) string {
	if len(raw.ProxyProvider) != 0 || len(raw.RuleProvider) != 0 {
		return "PROFILE_RESOURCE_DEFERRED"
	}
	if resourceRules(raw.Rule) {
		return "PROFILE_RESOURCE_DEFERRED"
	}
	for _, rules := range raw.SubRules {
		if resourceRules(rules) {
			return "PROFILE_RESOURCE_DEFERRED"
		}
	}
	if resourceDNS(raw) || resourceNames(raw.Sniffer.ForceDomain) || resourceNames(raw.Sniffer.SkipDomain) ||
		resourceNames(raw.Sniffer.SkipSrcAddress) || resourceNames(raw.Sniffer.SkipDstAddress) {
		return "PROFILE_RESOURCE_DEFERRED"
	}
	if len(raw.Listeners) != 0 {
		return "PROFILE_ADAPTER_DEFERRED"
	}
	for _, proxy := range raw.Proxy {
		switch proxy["type"] {
		case "direct", "reject":
		case "http", "socks5":
			for field, value := range proxy {
				// The upstream struct decoder matches field names without case.
				if strings.EqualFold(field, "tls") && value != false {
					return "PROFILE_ADAPTER_DEFERRED"
				}
			}
		default:
			return "PROFILE_ADAPTER_DEFERRED"
		}
	}
	for _, group := range raw.ProxyGroup {
		if group["type"] != "select" {
			return "PROFILE_ADAPTER_DEFERRED"
		}
	}
	return ""
}

func resourceDNS(raw *config.RawConfig) bool {
	dns := raw.DNS
	if len(dns.Fallback) != 0 && (dns.FallbackFilter.GeoIP || len(dns.FallbackFilter.GeoSite) != 0) {
		return true
	}
	if dns.EnhancedMode == C.DNSFakeIP {
		if raw.Profile.StoreFakeIP {
			return true
		}
		if dns.FakeIPFilterMode == C.FilterRule {
			if resourceRules(dns.FakeIPFilter) {
				return true
			}
		} else if resourceNames(dns.FakeIPFilter) {
			return true
		}
	}
	for _, policy := range []*orderedmap.OrderedMap[string, any]{dns.NameServerPolicy, dns.ProxyServerNameserverPolicy} {
		for entry := policy.Oldest(); entry != nil; entry = entry.Next() {
			if usesResource(entry.Key) {
				return true
			}
		}
	}
	return false
}

func resourceRules(rules []string) bool {
	for _, rule := range rules {
		kind, _, _, _ := RC.ParseRulePayload(rule, true)
		switch kind {
		case "GEOSITE", "GEOIP", "SRC-GEOIP", "IP-ASN", "SRC-IP-ASN", "AND", "OR", "NOT", "SUB-RULE", "RULE-SET":
			return true
		}
	}
	return false
}

func resourceNames(names []string) bool {
	for _, name := range names {
		if usesResource(name) {
			return true
		}
	}
	return false
}

func usesResource(name string) bool {
	key, _, _ := strings.Cut(strings.ToLower(name), ":")
	return key == "geosite" || key == "geoip" || key == "rule-set"
}
