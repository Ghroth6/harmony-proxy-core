//go:build with_gvisor

package vpntun

import (
	"github.com/metacubex/mihomo/component/profile/cachefile"
	"github.com/metacubex/mihomo/config"
	C "github.com/metacubex/mihomo/constant"
)

func runtimeDNSCacheReady(raw *config.RawConfig) bool {
	return raw.DNS.EnhancedMode != C.DNSFakeIP || !raw.Profile.StoreFakeIP || cachefile.Cache().DB != nil
}
