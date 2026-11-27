package protection

import (
	"sync"

	"github.com/metacubex/mihomo/component/dialer"
)

var hookInstallation sync.Mutex

// InstallDialerHook attaches the process owner's gate before engine operations.
// Registration changes do not replace the function read by the dialer.
func (g *Gate) InstallDialerHook() int32 {
	hookInstallation.Lock()
	defer hookInstallation.Unlock()
	if dialer.DefaultSocketHook != nil {
		return Busy
	}
	dialer.DefaultSocketHook = g.SocketControl
	return Success
}
