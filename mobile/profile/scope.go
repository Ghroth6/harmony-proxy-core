package profile

import (
	"errors"
	"strings"

	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/common/structure"
	"github.com/metacubex/mihomo/config"
	"github.com/metacubex/tls"
)

// PlatformOutboundDeferral is shared by start and reload. Constructors which
// consume runtime-owned resources do not in themselves make a profile unusable.
func PlatformOutboundDeferral(proxies []map[string]any) string {
	for _, proxy := range proxies {
		if code := platformOutboundDeferral(proxy); code != "" {
			return code
		}
	}
	return ""
}

func platformOutboundDeferral(proxy map[string]any) string {
	if proxy["type"] == "hysteria" {
		option := outbound.HysteriaOption{Protocol: textField(proxy, "protocol"), ObfsProtocol: textField(proxy, "obfs-protocol")}
		if option.EffectiveProtocol() == "faketcp" {
			return "PROFILE_HYSTERIA_FAKE_TCP_UNAVAILABLE"
		}
	}
	return ""
}

// ParseDeferral is used by preparation only. The upstream parser owns schema,
// protocol and group validation. Guard only work that needs a runtime owner.
func ParseDeferral(raw *config.RawConfig) string {
	if ProxyResourceDeferral(raw) != "" || RuleResourceDeferral(raw) != "" {
		return "PROFILE_RESOURCE_DEFERRED"
	}
	for _, proxy := range raw.Proxy {
		if code := platformOutboundDeferral(proxy); code != "" {
			return code
		}
		if code := preparationOutboundDeferral(proxy); code != "" {
			return code
		}
	}
	return ""
}

func preparationOutboundDeferral(proxy map[string]any) string {
	switch proxy["type"] {
	case "ssh":
		var option outbound.SshOption
		if proxyDecoder().Decode(proxy, &option) == nil && option.PrivateKey != "" && !strings.Contains(option.PrivateKey, "PRIVATE KEY") {
			return "PROFILE_ADAPTER_DEFERRED"
		}
	case "http", "socks5", "hysteria", "hysteria2", "tuic":
		if proxy["type"] == "http" || proxy["type"] == "socks5" {
			var option struct {
				TLS bool `proxy:"tls,omitempty"`
			}
			if proxyDecoder().Decode(proxy, &option) != nil || !option.TLS {
				break
			}
		}
		var pair struct {
			Certificate string `proxy:"certificate,omitempty"`
			PrivateKey  string `proxy:"private-key,omitempty"`
		}
		if proxyDecoder().Decode(proxy, &pair) == nil && externalKeyPair(pair.Certificate, pair.PrivateKey) {
			return "PROFILE_ADAPTER_DEFERRED"
		}
		if proxy["type"] == "hysteria2" {
			var option outbound.Hysteria2Option
			if proxyDecoder().Decode(proxy, &option) == nil && option.RealmOpts.Enable &&
				externalKeyPair(option.RealmOpts.Certificate, option.RealmOpts.PrivateKey) {
				return "PROFILE_ADAPTER_DEFERRED"
			}
		}
	case "masque":
		// CONNECT-IP creates its network stack in NewMasque. L4 opens it on dial.
		if textField(proxy, "network") != "h3-l4proxy" {
			return "PROFILE_ADAPTER_DEFERRED"
		}
	}
	return ""
}

func proxyDecoder() *structure.Decoder {
	return structure.NewDecoder(structure.Option{TagName: "proxy", WeaklyTypedInput: true, KeyReplacer: structure.DefaultKeyReplacer})
}

func externalKeyPair(certificate, privateKey string) bool {
	if certificate == "" && privateKey == "" {
		return false
	}
	// The upstream loader falls back to filesystem paths and installs a watcher
	// only when it cannot parse the two inline PEM values.
	_, err := tls.X509KeyPair([]byte(certificate), []byte(privateKey))
	return err != nil
}

var errProviderOutboundDeferred = errors.New("provider outbound requires a runtime-owned constructor")

func providerOutboundAdmission(proxy map[string]any) error {
	// Provider parsers have no configuration-owned ZeroTier planet reader.
	if proxy["type"] == "zerotier" || platformOutboundDeferral(proxy) != "" {
		return errProviderOutboundDeferred
	}
	return nil
}

func prepareProviderOutbound(proxy map[string]any) error {
	if preparationOutboundDeferral(proxy) != "" {
		return errProviderOutboundDeferred
	}
	return providerOutboundAdmission(proxy)
}

func textField(proxy map[string]any, name string) string {
	if value, ok := proxy[name]; ok {
		text, _ := value.(string)
		return text
	}
	for field, value := range proxy {
		if strings.EqualFold(structure.DefaultKeyReplacer.Replace(field), name) {
			text, _ := value.(string)
			return text
		}
	}
	return ""
}
