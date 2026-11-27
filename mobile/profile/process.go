package profile

import "sync/atomic"

const (
	preparationProcess = iota + 1
	runtimeProcess
)

var processRole atomic.Uint32

func claimProcess(role uint32) bool {
	return processRole.CompareAndSwap(0, role) || processRole.Load() == role
}

// EnterRuntime prevents semantic preparation in a process that owns live
// Mihomo state. Releasing a single run does not change process ownership.
func EnterRuntime() bool {
	return claimProcess(runtimeProcess)
}
