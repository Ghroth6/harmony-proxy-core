package outbound

import (
	"time"

	C "github.com/metacubex/mihomo/constant"
)

func (p *autoCloseProxyAdapter) InitialDialTimeout() time.Duration {
	return C.InitialDialTimeout(p.ProxyAdapter)
}

func (s *SingMux) InitialDialTimeout() time.Duration {
	return C.InitialDialTimeout(s.ProxyAdapter)
}
