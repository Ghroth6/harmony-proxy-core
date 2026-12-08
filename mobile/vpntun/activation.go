//go:build with_gvisor

package vpntun

import (
	"errors"

	"github.com/metacubex/mihomo/config"
	"github.com/metacubex/mihomo/hub/executor"
	"github.com/metacubex/mihomo/mobile/profile"
	"github.com/metacubex/mihomo/tunnel"
)

// Decoding and planning leave the active listener and its readers in place.
// Only after a successful plan may Reload retire them and install a replacement.
type runProfilePlan struct {
	configurationID string
	raw             *config.RawConfig
	proxies         map[string]proxyResourceLocation
	rules           map[string]ruleResourceLocation
}

func decodeRunProfile(input []byte, vpn bool, invalidCode string) (*config.RawConfig, string) {
	raw, err := profile.DecodeRuntime(input)
	if errors.Is(err, profile.ErrTransparentListener) {
		return nil, "VPN_TRANSPARENT_LISTENER_UNSUPPORTED"
	}
	if err != nil {
		return nil, invalidCode
	}
	if code := profile.RuleResourceDeferral(raw); code != "" {
		return nil, code
	}
	if code := profile.ProxyResourceDeferral(raw); code != "" {
		return nil, code
	}
	if code := profile.PlatformOutboundDeferral(raw.Proxy); code != "" {
		return nil, code
	}
	if !vpn && !requestsExplicitListener(raw) {
		return nil, "PROXY_NO_USABLE_ENTRY"
	}
	return raw, ""
}

func (e *Engine) planRunProfile(configurationID string, raw *config.RawConfig) (*runProfilePlan, string) {
	scope := profile.MaterialScope{RuntimeHome: e.home, ConfigurationID: configurationID}
	if code := profile.BindOutboundCredentials(raw, scope); code != "" {
		return nil, code
	}
	if code := profile.BindZeroTierPlanets(raw, scope); code != "" {
		return nil, code
	}
	if !runtimeDNSCacheReady(raw) {
		return nil, "VPN_DNS_CACHE_UNAVAILABLE"
	}
	proxies, valid := planProxyResources(e.home, configurationID, raw)
	if !valid {
		return nil, "PROFILE_PROXY_RESOURCE_OWNER_INVALID"
	}
	rules, valid := planRuleResources(e.home, configurationID, raw)
	if !valid {
		return nil, "PROFILE_RULE_RESOURCE_OWNER_INVALID"
	}
	return &runProfilePlan{configurationID: configurationID, raw: raw, proxies: proxies, rules: rules}, ""
}

type activationCodes struct {
	cancelled, parseFailed, listenerNotReady string
}

func (e *Engine) applyRunProfile(plan *runProfilePlan, revision uint64, attempt *startup, codes activationCodes) string {
	if attempt.state.Load() != startPending {
		return codes.cancelled
	}
	if err := e.installGeoResources(attempt.generation, plan.configurationID, plan.raw); err != nil {
		return "GEO_MATCHER_UNAVAILABLE"
	}
	parsed, err := config.ParseRawConfig(plan.raw)
	if err != nil {
		if errors.Is(err, config.ErrProxyRelease) {
			e.closeErr = errors.Join(e.closeErr, err)
		}
		return geoRuntimeCode(err, codes.parseFailed)
	}
	if attempt.state.Load() != startPending {
		e.closeErr = errors.Join(e.closeErr, profile.ReleaseParsed(parsed))
		return codes.cancelled
	}
	// Mihomo stores manual selections by group name. The app also keys them
	// by configuration and checks the live membership revision before writes.
	storeSelected := parsed.Profile.StoreSelected && e.nodeStore != nil && plan.configurationID != ""
	parsed.Profile.StoreSelected = false
	e.installRuleResources(attempt.generation, plan.rules, parsed)
	e.installProxyResources(attempt.generation, plan.proxies, parsed)
	e.nodeGraph = &runNodes{configurationID: plan.configurationID, config: parsed, storeSelected: storeSelected}
	e.applied = true
	attempt.applied.Store(true)
	if err := executor.ApplyConfigForRun(parsed, true, e.flowRun); err != nil {
		e.closeErr = errors.Join(e.closeErr, err)
		return "VPN_RELEASE_FAILED"
	}
	if attempt.state.Load() != startPending {
		return codes.cancelled
	}
	if !bindingsReady(parsed) {
		return codes.listenerNotReady
	}
	if err := e.bindController(parsed, attempt.generation, revision); err != nil {
		return "CONTROLLER_LISTENER_NOT_READY"
	}
	return ""
}

func (e *Engine) commitRunProfile(attempt *startup, revision uint64) bool {
	pruned := e.restoreNodePreferences()
	if !attempt.state.CompareAndSwap(startPending, startCommitted) {
		return false
	}
	e.pruneNodePreferences(pruned)
	if e.sessionMode != nil {
		tunnel.SetMode(*e.sessionMode)
	}
	if revision == 1 {
		e.traffic = newTrafficBaseline()
	}
	tunnel.OnRunning()
	e.profileRevision = revision
	e.last = Snapshot{Generation: attempt.generation, State: "running"}
	e.controller.Activate()
	return true
}
