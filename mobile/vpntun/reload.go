//go:build with_gvisor

package vpntun

import (
	"errors"

	"github.com/metacubex/mihomo/component/resolver"
	"github.com/metacubex/mihomo/tunnel"
)

const maxProfileRevision = 1<<53 - 1

type ReloadReceipt struct {
	Snapshot
	ProfileRevision uint64 `json:"profileRevision"`
	Applied         bool   `json:"applied"`
}

// Reload applies the replacement through the same listener and tunnel engine
// as Start. It retains the run's platform TUN, protection and network lease.
func (e *Engine) Reload(generation, expectedRevision uint64, input []byte) ReloadReceipt {
	e.mu.Lock()
	defer e.mu.Unlock()
	if generation == 0 || generation != e.last.Generation {
		return ReloadReceipt{Snapshot: Snapshot{Generation: generation, State: "absent", Code: "RUN_RELOAD_NOT_RUNNING"}}
	}
	reject := func(code string) ReloadReceipt {
		snapshot := e.last
		snapshot.Code = code
		return ReloadReceipt{Snapshot: snapshot, ProfileRevision: e.profileRevision}
	}
	stop := func(code string) ReloadReceipt {
		return ReloadReceipt{Snapshot: e.stopLocked(code), ProfileRevision: e.profileRevision}
	}
	if e.last.State != "running" {
		return reject("RUN_RELOAD_NOT_RUNNING")
	}
	if expectedRevision == 0 || expectedRevision >= maxProfileRevision || expectedRevision != e.profileRevision {
		return reject("RUN_RELOAD_REVISION_MISMATCH")
	}
	raw, code := decodeRunProfile(input, e.transport != nil, "RUN_RELOAD_CONFIG_INVALID")
	if code != "" {
		return reject(code)
	}
	plan, code := e.planRunProfile(e.nodeGraph.configurationID, raw)
	if code != "" {
		return reject(code)
	}
	attempt := e.startup.Load()
	if !attempt.state.CompareAndSwap(startCommitted, startPending) {
		return reject("RUN_RELOAD_CANCELLED")
	}
	tunnel.OnSuspend()
	e.closeController()
	if e.closeErr != nil {
		return stop("VPN_RELEASE_FAILED")
	}
	e.requests.stop()
	e.health.stop()
	e.nodeGraph.retire()
	e.closeErr = errors.Join(e.closeErr, e.releaseRuleResources())
	e.closeErr = errors.Join(e.closeErr, e.releaseGeoResources())
	e.cancelProxyResources()
	if attempt.state.Load() != startPending {
		return stop("RUN_RELOAD_CANCELLED")
	}
	resolver.StoreFakePoolState()
	codes := activationCodes{"RUN_RELOAD_CANCELLED", "RUN_RELOAD_PARSE_FAILED", "RUN_RELOAD_LISTENER_NOT_READY"}
	if code := e.applyRunProfile(plan, e.profileRevision+1, attempt, codes); code != "" {
		return stop(code)
	}
	if e.transport != nil && e.transport.Err() != nil {
		return stop("VPN_TUN_IO_FAILED")
	}
	if !e.commitRunProfile(attempt, e.profileRevision+1) {
		return stop("RUN_RELOAD_CANCELLED")
	}
	return ReloadReceipt{Snapshot: e.last, ProfileRevision: e.profileRevision, Applied: true}
}
