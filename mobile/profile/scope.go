package profile

import (
	"slices"
	"strings"

	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/common/orderedmap"
	"github.com/metacubex/mihomo/config"
	C "github.com/metacubex/mihomo/constant"
	RC "github.com/metacubex/mihomo/rules/common"
)

// ParseDeferral describes which upstream parse paths still need an isolated
// resource or owned-worker contract. Those inputs remain valid candidates for
// later preparation and must not be classified as invalid here.
func ParseDeferral(raw *config.RawConfig) string {
	if ProxyResourceDeferral(raw) != "" || RuleResourceDeferral(raw) != "" {
		return "PROFILE_RESOURCE_DEFERRED"
	}
	if resourceRulesWithProviders(raw.Rule, raw.RuleProvider) {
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
	if code := proxyConstructorDeferral(raw.Proxy); code != "" {
		return code
	}
	for _, group := range raw.ProxyGroup {
		switch group["type"] {
		case "select", "url-test", "fallback", "load-balance":
		default:
			return "PROFILE_ADAPTER_DEFERRED"
		}
	}
	return ""
}

func proxyConstructorDeferral(proxies []map[string]any) string {
	for _, proxy := range proxies {
		switch proxy["type"] {
		case "direct", "dns", "reject", "rematch":
		case "http", "socks5":
			for field, value := range proxy {
				// The upstream struct decoder matches field names without case.
				if strings.EqualFold(field, "tls") && value != false {
					return "PROFILE_ADAPTER_DEFERRED"
				}
			}
		case "ss":
			if !baseOutboundFields(proxy, "cipher", "password") {
				return "PROFILE_ADAPTER_DEFERRED"
			}
		case "ssr":
			if !baseOutboundFields(proxy, "cipher", "password", "obfs", "obfs-param", "protocol", "protocol-param") {
				return "PROFILE_ADAPTER_DEFERRED"
			}
		case "vmess":
			if !baseOutboundFields(proxy, "uuid", "alterid", "cipher", "tls", "servername", "skip-cert-verify", "alpn", "fingerprint") {
				return "PROFILE_ADAPTER_DEFERRED"
			}
		case "vless":
			if !baseOutboundFields(proxy, "uuid", "flow", "tls", "servername", "skip-cert-verify", "alpn", "fingerprint") {
				return "PROFILE_ADAPTER_DEFERRED"
			}
		case "trojan":
			if !baseOutboundFields(proxy, "password", "sni", "skip-cert-verify", "alpn", "fingerprint") {
				return "PROFILE_ADAPTER_DEFERRED"
			}
		case "snell":
			if !baseOutboundFields(proxy, "psk", "version") || createsSnellPool(proxy) {
				return "PROFILE_ADAPTER_DEFERRED"
			}
		case "ssh":
			if !baseOutboundFields(proxy, "username", "password", "host-key", "host-key-algorithms") {
				return "PROFILE_ADAPTER_DEFERRED"
			}
		case "hysteria":
			protocol := (outbound.HysteriaOption{Protocol: textField(proxy, "protocol"),
				ObfsProtocol: textField(proxy, "obfs-protocol")}).EffectiveProtocol()
			if protocol == "faketcp" {
				return "PROFILE_HYSTERIA_FAKE_TCP_UNAVAILABLE"
			}
			if protocol != outbound.DefaultProtocol || !baseOutboundFields(proxy, "protocol", "obfs-protocol", "up", "down",
				"up-speed", "down-speed", "auth", "auth-str", "obfs", "sni", "skip-cert-verify", "fingerprint", "alpn") {
				return "PROFILE_ADAPTER_DEFERRED"
			}
		case "hysteria2":
			if !baseOutboundFields(proxy, "password", "sni", "skip-cert-verify", "fingerprint", "alpn",
				"obfs", "obfs-password", "up", "down", "udp-mtu") {
				return "PROFILE_ADAPTER_DEFERRED"
			}
		case "tuic":
			if !baseOutboundFields(proxy, "token", "uuid", "password", "sni", "skip-cert-verify", "fingerprint", "alpn",
				"congestion-controller", "udp-relay-mode", "udp-over-stream", "udp-over-stream-version") {
				return "PROFILE_ADAPTER_DEFERRED"
			}
		case "shadowquic":
			if !baseOutboundFields(proxy, "username", "password", "sni", "alpn", "quic-versions", "udp-over-stream") {
				return "PROFILE_ADAPTER_DEFERRED"
			}
		case "anytls":
			if !baseOutboundFields(proxy, "password", "sni", "skip-cert-verify", "fingerprint", "alpn", "disable-reuse") {
				return "PROFILE_ADAPTER_DEFERRED"
			}
		case "mieru":
			if !baseOutboundFields(proxy, "username", "password", "transport", "port-range", "multiplexing") {
				return "PROFILE_ADAPTER_DEFERRED"
			}
		case "sudoku":
			if !baseOutboundFields(proxy, "key", "aead-method", "table-type", "padding-min", "padding-max",
				"http-mask", "enable-pure-downlink", "multiplex") {
				return "PROFILE_ADAPTER_DEFERRED"
			}
		case "trusttunnel":
			if !baseOutboundFields(proxy, "username", "password", "sni", "skip-cert-verify", "fingerprint", "alpn", "quic",
				"congestion-controller", "max-connections", "min-streams", "max-streams") {
				return "PROFILE_ADAPTER_DEFERRED"
			}
		case "gost-relay":
			if !baseOutboundFields(proxy, "username", "password", "forward", "mux", "tls", "sni", "skip-cert-verify", "fingerprint") {
				return "PROFILE_ADAPTER_DEFERRED"
			}
		case "masque":
			if textField(proxy, "network") != "h3-l4proxy" ||
				!baseOutboundFields(proxy, "network", "private-key", "public-key", "sni", "handshake-timeout", "skip-cert-verify") {
				return "PROFILE_ADAPTER_DEFERRED"
			}
		case "wireguard":
			if !baseOutboundFields(proxy, "ip", "ipv6", "private-key", "public-key", "pre-shared-key", "ip-stack",
				"allowed-ips", "reserved", "mtu", "workers", "persistent-keepalive", "peers") {
				return "PROFILE_ADAPTER_DEFERRED"
			}
		case "tailscale":
			if !baseOutboundFields(proxy, "hostname", "auth-key", "control-url", "state-dir", "ephemeral", "accept-routes") {
				return "PROFILE_ADAPTER_DEFERRED"
			}
		case "easytier":
			if easyTierUDPRequested(proxy) {
				return "PROFILE_EASYTIER_UDP_DEFERRED"
			}
			if !baseOutboundFields(proxy, "network-name", "network-secret", "hostname", "ipv4", "dhcp", "peers",
				"listeners", "no-listener", "stun-servers", "stun-servers-v6", "disable-p2p", "enable-encryption", "accept-dns") {
				return "PROFILE_ADAPTER_DEFERRED"
			}
		case "openvpn":
			if !baseOutboundFields(proxy, "proto", "dev", "ca", "cert", "key", "cipher", "data-ciphers",
				"data-ciphers-fallback", "auth", "username", "password", "ip-stack", "mtu", "handshake-timeout",
				"tls-auth", "key-direction", "tls-crypt", "tls-crypt-v2", "tran-window") {
				return "PROFILE_ADAPTER_DEFERRED"
			}
		default:
			return "PROFILE_ADAPTER_DEFERRED"
		}
	}
	return ""
}

func easyTierUDPRequested(proxy map[string]any) bool {
	for field, value := range proxy {
		if strings.EqualFold(field, "udp") {
			return value != false
		}
	}
	return false
}

func textField(proxy map[string]any, name string) string {
	for field, value := range proxy {
		if strings.EqualFold(field, name) {
			text, _ := value.(string)
			return text
		}
	}
	return ""
}

// These constructor inputs have no external assets or persistent workers.
// Extended transports and credential files have separate preparation paths.
func baseOutboundFields(proxy map[string]any, protocolFields ...string) bool {
	for field, value := range proxy {
		field = strings.ToLower(field)
		switch field {
		case "name", "type", "server", "port", "udp", "dialer-proxy", "ip-version":
			continue
		case "network":
			if value == "" || value == "tcp" {
				continue
			}
		}
		if !slices.Contains(protocolFields, field) {
			return false
		}
	}
	return true
}

func createsSnellPool(proxy map[string]any) bool {
	for field, value := range proxy {
		if strings.EqualFold(field, "version") {
			version, ok := value.(int)
			if !ok || version == 2 {
				return true
			}
		}
	}
	return false
}

func resourceDNS(raw *config.RawConfig) bool {
	dns := raw.DNS
	if len(dns.Fallback) != 0 && (dns.FallbackFilter.GeoIP || len(dns.FallbackFilter.GeoSite) != 0) {
		return true
	}
	if dns.EnhancedMode == C.DNSFakeIP {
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
	return resourceRulesWithProviders(rules, nil)
}

func resourceRulesWithProviders(rules []string, providers map[string]map[string]any) bool {
	for _, rule := range rules {
		kind, payload, _, _ := RC.ParseRulePayload(rule, true)
		if kind == "RULE-SET" && providers[payload] != nil {
			continue
		}
		if config.RuleRequiresResource(kind) {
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
