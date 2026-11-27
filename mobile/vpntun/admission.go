//go:build with_gvisor

package vpntun

import (
	"net"
	"sync"

	C "github.com/metacubex/mihomo/constant"
)

type admittedTunnel struct {
	C.Tunnel
	lock   sync.Mutex
	sealed bool
	active sync.WaitGroup
}

func (t *admittedTunnel) enter() bool {
	t.lock.Lock()
	defer t.lock.Unlock()
	if t.sealed {
		return false
	}
	t.active.Add(1)
	return true
}

func (t *admittedTunnel) seal() {
	t.lock.Lock()
	defer t.lock.Unlock()
	t.sealed = true
}

func (t *admittedTunnel) HandleTCPConn(conn net.Conn, metadata *C.Metadata) {
	if !t.enter() {
		_ = conn.Close()
		return
	}
	defer t.active.Done()
	t.Tunnel.HandleTCPConn(conn, metadata)
}

func (t *admittedTunnel) HandleUDPPacket(packet C.UDPPacket, metadata *C.Metadata) {
	if !t.enter() {
		packet.Drop()
		return
	}
	defer t.active.Done()
	t.Tunnel.HandleUDPPacket(packet, metadata)
}
