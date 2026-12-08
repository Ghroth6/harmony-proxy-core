package constant

import "context"

// RunWork admits work that can still use sockets or publish process state.
// An admitted worker must call done after its last such operation.
type RunWork interface {
	BeginWork() (ctx context.Context, done func(), admitted bool)
}
