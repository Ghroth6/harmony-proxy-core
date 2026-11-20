//go:build with_gvisor

package vpntun

import "github.com/metacubex/mihomo/tunnel"

type ModeReceipt struct {
	Generation uint64 `json:"generation"`
	Mode       string `json:"mode"`
	Temporary  bool   `json:"temporary"`
	Code       string `json:"code"`
}

// SessionMode reads or changes the current run's temporary traffic mode.
// A blank request reads the actual mode selected by Mihomo.
func (e *Engine) SessionMode(generation uint64, requested string) ModeReceipt {
	e.mu.Lock()
	defer e.mu.Unlock()
	result := ModeReceipt{Generation: generation}
	activation := e.startup.Load()
	if generation == 0 || e.last.Generation != generation || e.last.State != "running" ||
		activation == nil || activation.state.Load() != startCommitted || e.transport != nil && e.transport.Err() != nil {
		result.Code = "RUN_MODE_UNAVAILABLE"
		return result
	}
	if requested != "" {
		mode, ok := tunnel.ModeMapping[requested]
		if !ok {
			result.Code = "RUN_MODE_INVALID"
		} else {
			e.sessionMode = &mode
			tunnel.SetMode(mode)
		}
	}
	result.Mode = tunnel.Mode().String()
	result.Temporary = e.sessionMode != nil
	return result
}
