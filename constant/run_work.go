package constant

import (
	"context"
	"net"
)

// RunWork admits work that can still use sockets or publish process state.
// An admitted worker must call done after its last such operation.
type RunWork interface {
	BeginWork() (ctx context.Context, done func(), admitted bool)
	// OwnConn closes a socket at seal and includes its close result in retirement.
	OwnConn(net.Conn) (net.Conn, error)
}
