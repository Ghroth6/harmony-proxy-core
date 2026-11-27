//go:build with_gvisor

package vpntun

import (
	"errors"

	"github.com/metacubex/mihomo/component/resolver"
	"github.com/metacubex/mihomo/config"
	"github.com/metacubex/mihomo/hub/executor"
	"github.com/metacubex/mihomo/mobile/profile"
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
	raw, err := profile.DecodeRuntime(input)
	if errors.Is(err, profile.ErrTransparentListener) {
		return reject("VPN_TRANSPARENT_LISTENER_UNSUPPORTED")
	}
	if err != nil {
		return reject("RUN_RELOAD_CONFIG_INVALID")
	}
	if code := profile.BindZeroTierPlanets(raw, profile.MaterialScope{RuntimeHome: e.home, ConfigurationID: e.nodeGraph.configurationID}); code != "" {
		return reject(code)
	}
	if code := profile.ParseDeferral(raw); code != "" {
		return reject(code)
	}
	if e.transport == nil && !requestsExplicitListener(raw) {
		return reject("PROXY_NO_USABLE_ENTRY")
	}
	if !runtimeDNSCacheReady(raw) {
		return reject("VPN_DNS_CACHE_UNAVAILABLE")
	}
	locations, valid := planProxyResources(e.home, e.nodeGraph.configurationID, raw)
	if !valid {
		return reject("PROFILE_PROXY_RESOURCE_OWNER_INVALID")
	}
	ruleLocations, valid := planRuleResources(e.home, e.nodeGraph.configurationID, raw)
	if !valid {
		return reject("PROFILE_RULE_RESOURCE_OWNER_INVALID")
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
	if err := e.installGeoResources(generation, e.nodeGraph.configurationID, raw); err != nil {
		return stop("GEO_MATCHER_UNAVAILABLE")
	}
	parsed, err := config.ParseRawConfig(raw)
	if err != nil {
		if errors.Is(err, config.ErrProxyRelease) {
			e.closeErr = errors.Join(e.closeErr, err)
		}
		return stop(geoRuntimeCode(err, "RUN_RELOAD_PARSE_FAILED"))
	}
	if attempt.state.Load() != startPending {
		e.closeErr = errors.Join(e.closeErr, profile.ReleaseParsed(parsed))
		return stop("RUN_RELOAD_CANCELLED")
	}
	parsed.Profile.StoreSelected = false
	e.installRuleResources(generation, ruleLocations, parsed)
	e.installProxyResources(generation, locations, parsed)
	e.nodeGraph = &runNodes{configurationID: e.nodeGraph.configurationID, config: parsed}
	if err := executor.ApplyConfigSuspended(parsed, true); err != nil {
		e.closeErr = errors.Join(e.closeErr, err)
		return stop("VPN_RELEASE_FAILED")
	}
	if !bindingsReady(parsed) {
		return stop("RUN_RELOAD_LISTENER_NOT_READY")
	}
	if err := e.bindController(parsed, generation, e.profileRevision+1); err != nil {
		return stop("CONTROLLER_LISTENER_NOT_READY")
	}
	if e.transport != nil && e.transport.Err() != nil {
		return stop("VPN_TUN_IO_FAILED")
	}
	pruned := e.restoreNodePreferences()
	if !attempt.state.CompareAndSwap(startPending, startCommitted) {
		return stop("RUN_RELOAD_CANCELLED")
	}
	e.pruneNodePreferences(pruned)
	if e.sessionMode != nil {
		tunnel.SetMode(*e.sessionMode)
	}
	tunnel.OnRunning()
	e.profileRevision++
	e.controller.Activate()
	return ReloadReceipt{Snapshot: e.last, ProfileRevision: e.profileRevision, Applied: true}
}
