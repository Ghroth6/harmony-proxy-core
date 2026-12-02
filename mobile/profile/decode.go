// Package profile owns the fixed engine's input normalization and scoped
// semantic preparation. It does not publish or load a running configuration.
package profile

import (
	"bytes"
	"errors"

	"github.com/metacubex/mihomo/component/age"
	"github.com/metacubex/mihomo/config"
)

var ErrTransparentListener = errors.New("OHOS transparent listener unsupported")

// DecodeRuntime decodes effective application input. The OHOS platform owns
// the system TUN and interface selection. Resource paths, overrides and user
// settings are already supplied by the caller.
func DecodeRuntime(input []byte) (*config.RawConfig, error) {
	if len(bytes.TrimSpace(input)) == 0 {
		return nil, errors.New("empty configuration")
	}
	raw, err := config.UnmarshalManagedConfig(input)
	if err != nil {
		return nil, err
	}
	if raw.RedirPort != 0 || raw.TProxyPort != 0 || raw.IPTables.Enable {
		return nil, ErrTransparentListener
	}
	raw.MobileRuleResources = true
	raw.MobileProxyResources = true
	raw.MobileProviderAdmission = managedProviderCredentials(MaterialScope{})
	raw.Interface, raw.RoutingMark = "", 0
	raw.Tun.Enable, raw.Tun.AutoRoute, raw.Tun.AutoDetectInterface = false, false, false
	kept := make([]map[string]any, 0, len(raw.Listeners))
	for _, item := range raw.Listeners {
		switch item["type"] {
		case "redir", "tproxy", "tun":
			continue
		}
		kept = append(kept, item)
	}
	raw.Listeners = kept
	return raw, nil
}

func isEncrypted(input []byte) bool {
	return bytes.HasPrefix(input, []byte(age.FileHeader))
}
