//go:build !no_easytier

package outbound

import (
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"
)

func TestWrappedColdDialTimeout(t *testing.T) {
	cold := &EasyTier{}
	wrapped := &autoCloseProxyAdapter{ProxyAdapter: &SingMux{ProxyAdapter: cold}}
	if got := C.InitialDialTimeout(wrapped); got != 20*time.Second {
		t.Fatalf("wrapped cold budget %s", got)
	}
	cold.streamReady = true
	if got := C.InitialDialTimeout(wrapped); got != 0 {
		t.Fatalf("wrapped warm budget %s", got)
	}
	if got := C.InitialDialTimeout(&Base{}); got != 0 {
		t.Fatalf("ordinary adapter budget %s", got)
	}
}
