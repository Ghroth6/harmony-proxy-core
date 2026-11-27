//go:build with_gvisor

package vpntun

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"

	"github.com/metacubex/mihomo/component/resolver"
	"github.com/metacubex/mihomo/config"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/dns"
	"github.com/metacubex/mihomo/hub/executor"
	"github.com/metacubex/mihomo/hub/route"
	"github.com/metacubex/mihomo/listener"
	"github.com/metacubex/mihomo/mobile/network"
	"github.com/metacubex/mihomo/mobile/profile"
	"github.com/metacubex/mihomo/mobile/protection"
	"github.com/metacubex/mihomo/tunnel"
	"github.com/metacubex/mihomo/tunnel/statistic"
)

type Snapshot struct {
	Generation uint64 `json:"generation"`
	State      string `json:"state"`
	Code       string `json:"code"`
}

type ProxyOptions struct {
	Home              string `json:"home"`
	NetworkGeneration uint64 `json:"networkGeneration"`
	ConfigurationID   string `json:"configurationId,omitempty"`
}

const (
	startPending = iota
	startCancelled
	startCommitted
)

type startup struct {
	generation uint64
	state      atomic.Uint32
}

// Engine serializes ownership of the process-wide Mihomo configuration.
// Use one Engine per library process.
type Engine struct {
	mu              sync.Mutex
	protected       *protection.Gate
	home            string
	last            Snapshot
	transport       *Transport
	applied         bool
	closeErr        error
	requests        subscriptionRequests
	networkLease    *network.Lease
	profileRevision uint64
	traffic         trafficBaseline
	sessionMode     *tunnel.TunnelMode
	nodeGraph       *runNodes
	nodeStore       NodePreferenceStore
	controller      *route.MobileController
	health          nodeHealth
	ruleResources   atomic.Pointer[runRuleResources]
	geoResources    atomic.Pointer[runGeoResources]
	proxyResources  atomic.Pointer[runProxyResources]
	// One activation fence survives for the run so Stop can reject any later
	// replacement even while it waits for the engine mutex.
	startup atomic.Pointer[startup]
}

func NewEngine(gate *protection.Gate) *Engine {
	return &Engine{protected: gate}
}

// Start consumes the device. The configuration bytes are the effective input
// selected by the application for this operation.
func (e *Engine) Start(generation uint64, device PacketDevice, input []byte, options Options) Snapshot {
	if device == nil {
		return Snapshot{Generation: generation, State: "stopped", Code: "VPN_DESCRIPTOR_SETUP_FAILED"}
	}
	return e.start(generation, device, input, options)
}

// StartProxy activates only explicit listeners, with no system TUN or VPN
// protection callback. The same configuration and network ownership apply.
func (e *Engine) StartProxy(generation uint64, input []byte, options ProxyOptions) Snapshot {
	return e.start(generation, nil, input, Options{Home: options.Home, NetworkGeneration: options.NetworkGeneration, ConfigurationID: options.ConfigurationID})
}

func (e *Engine) start(generation uint64, device PacketDevice, input []byte, options Options) Snapshot {
	e.mu.Lock()
	defer e.mu.Unlock()
	if generation != 0 && generation == e.last.Generation {
		if result := rejectDevice(generation, device, ""); result.State == "cleanup-failed" {
			return result
		}
		if e.last.State == "running" && (device != nil) != (e.transport != nil) {
			conflict := e.last
			conflict.Code = "VPN_RUN_MODE_MISMATCH"
			return conflict
		}
		return e.last
	}
	if generation == 0 || generation > 0x7fffffff || generation <= e.last.Generation {
		return rejectDevice(generation, device, "VPN_GENERATION_INVALID")
	}
	if e.last.State == "running" || e.last.State == "cleanup-failed" {
		return rejectDevice(generation, device, "VPN_RUN_BUSY")
	}
	e.last = Snapshot{Generation: generation, State: "stopped"}
	e.profileRevision = 0
	e.sessionMode = nil
	attempt := &startup{generation: generation}
	e.startup.Store(attempt)
	vpn := device != nil
	if !profile.EnterRuntime() {
		return e.failStart(device, "VPN_PREPARATION_PROCESS")
	}
	if vpn && !e.protected.Ready(generation) {
		return e.failStart(device, "VPN_PROTECTION_UNAVAILABLE")
	}
	lease, code := network.Acquire(options.NetworkGeneration)
	if code != "" {
		return e.failStart(device, code)
	}
	e.networkLease = lease
	raw, err := profile.DecodeRuntime(input)
	if errors.Is(err, profile.ErrTransparentListener) {
		return e.failStart(device, "VPN_TRANSPARENT_LISTENER_UNSUPPORTED")
	}
	if err != nil {
		return e.failStart(device, "VPN_CONFIG_INVALID")
	}
	if code := profile.RuleResourceDeferral(raw); code != "" {
		return e.failStart(device, code)
	}
	if code := profile.ProxyResourceDeferral(raw); code != "" {
		return e.failStart(device, code)
	}
	if vpn {
		if _, err := parseOptions(options); err != nil {
			return e.failStart(device, "VPN_TUN_OPTIONS_INVALID")
		}
	} else if !requestsExplicitListener(raw) {
		return e.failStart(device, "PROXY_NO_USABLE_ENTRY")
	}
	if !filepath.IsAbs(options.Home) {
		return e.failStart(device, "VPN_HOME_INVALID")
	}
	home := filepath.Clean(options.Home)
	if e.home != "" && home != e.home {
		return e.failStart(device, "VPN_HOME_INVALID")
	}
	if stat, err := os.Stat(home); err != nil || !stat.IsDir() {
		return e.failStart(device, "VPN_HOME_INVALID")
	}
	if e.home == "" {
		C.SetHomeDir(home)
		e.home = home
	}
	if code := profile.BindZeroTierPlanets(raw, profile.MaterialScope{RuntimeHome: e.home, ConfigurationID: options.ConfigurationID}); code != "" {
		return e.failStart(device, code)
	}
	if attempt.state.Load() == startCancelled {
		return e.failStart(device, "VPN_START_CANCELLED")
	}
	if !vpn && e.protected.BeginProxy(generation) != protection.Success {
		return e.failStart(device, "PROXY_SOCKET_ADMISSION_FAILED")
	}
	if attempt.state.Load() == startCancelled {
		return e.failStart(device, "VPN_START_CANCELLED")
	}
	if !runtimeDNSCacheReady(raw) {
		return e.failStart(device, "VPN_DNS_CACHE_UNAVAILABLE")
	}
	locations, valid := planProxyResources(e.home, options.ConfigurationID, raw)
	if !valid {
		return e.failStart(device, "PROFILE_PROXY_RESOURCE_OWNER_INVALID")
	}
	ruleLocations, valid := planRuleResources(e.home, options.ConfigurationID, raw)
	if !valid {
		return e.failStart(device, "PROFILE_RULE_RESOURCE_OWNER_INVALID")
	}
	if err := e.installGeoResources(generation, options.ConfigurationID, raw); err != nil {
		return e.failStart(device, "GEO_MATCHER_UNAVAILABLE")
	}
	configuration, err := config.ParseRawConfig(raw)
	if err != nil {
		if errors.Is(err, config.ErrProxyRelease) {
			e.closeErr = errors.Join(e.closeErr, err)
		}
		return e.failStart(device, geoRuntimeCode(err, "VPN_CONFIG_INVALID"))
	}
	configuration.Profile.StoreSelected = false
	e.installRuleResources(generation, ruleLocations, configuration)
	e.installProxyResources(generation, locations, configuration)
	e.nodeGraph = &runNodes{configurationID: options.ConfigurationID, config: configuration}
	e.applied = true
	if err := executor.ApplyConfigSuspended(configuration, true); err != nil {
		e.closeErr = errors.Join(e.closeErr, err)
		return e.failStart(device, "VPN_RELEASE_FAILED")
	}
	if attempt.state.Load() == startCancelled {
		return e.failStart(device, "VPN_START_CANCELLED")
	}
	if !bindingsReady(configuration) {
		return e.failStart(device, "VPN_LISTENER_NOT_READY")
	}
	if err := e.bindController(configuration, generation, 1); err != nil {
		return e.failStart(device, "CONTROLLER_LISTENER_NOT_READY")
	}
	if vpn {
		e.transport, err = Open(context.Background(), device, options, tunnel.Tunnel)
		if err != nil {
			var failure *openFailure
			if errors.As(err, &failure) {
				e.closeErr = errors.Join(e.closeErr, failure.cleanup)
			}
			return e.stopLocked("VPN_TUN_START_FAILED")
		}
		if e.transport.Err() != nil {
			return e.stopLocked("VPN_TUN_IO_FAILED")
		}
	}
	pruned := e.restoreNodePreferences()
	if !attempt.state.CompareAndSwap(startPending, startCommitted) {
		return e.stopLocked("VPN_START_CANCELLED")
	}
	e.pruneNodePreferences(pruned)
	e.traffic = newTrafficBaseline()
	tunnel.OnRunning()
	e.profileRevision = 1
	e.last = Snapshot{Generation: generation, State: "running"}
	e.controller.Activate()
	return e.last
}

func requestsExplicitListener(raw *config.RawConfig) bool {
	return raw.Port != 0 || raw.SocksPort != 0 || raw.MixedPort != 0 ||
		raw.ShadowSocksConfig != "" || raw.VmessConfig != "" || raw.TuicServer.Enable || len(raw.Listeners) != 0
}

func bindingsReady(cfg *config.Config) bool {
	general, ports := cfg.General, listener.GetPorts()
	if ports.Port != general.Port || ports.SocksPort != general.SocksPort || ports.MixedPort != general.MixedPort {
		return false
	}
	if (ports.ShadowSocksConfig != "") != (general.ShadowSocksConfig != "") ||
		(ports.VmessConfig != "") != (general.VmessConfig != "") ||
		listener.GetTuicConf().Enable != general.TuicServer.Enable {
		return false
	}
	dnsAddress := ""
	if cfg.DNS.Enable {
		dnsAddress = cfg.DNS.Listen
	}
	return dns.ListenerReady(dnsAddress) && listener.InboundListenersReady(cfg.Listeners)
}

func rejectDevice(generation uint64, device PacketDevice, code string) Snapshot {
	if device != nil {
		if err := device.Close(); err != nil {
			return Snapshot{Generation: generation, State: "cleanup-failed", Code: "VPN_DESCRIPTOR_RELEASE_FAILED"}
		}
	}
	return Snapshot{Generation: generation, State: "stopped", Code: code}
}

func (e *Engine) failStart(device PacketDevice, code string) Snapshot {
	e.last = rejectDevice(e.last.Generation, device, code)
	if e.last.State == "cleanup-failed" {
		e.closeErr = errors.Join(e.closeErr, errors.New("VPN descriptor release failed"))
	}
	return e.stopLocked(e.last.Code)
}

func (e *Engine) Stop(generation uint64) Snapshot {
	if attempt := e.startup.Load(); attempt != nil && attempt.generation == generation &&
		attempt.state.Swap(startCancelled) == startPending {
		// Close fresh physical socket admission while startup or reload unwinds.
		_ = e.protected.Unregister(generation)
	}
	if resources := e.ruleResources.Load(); resources != nil && resources.generation == generation {
		resources.cancel()
	}
	if resources := e.geoResources.Load(); resources != nil && resources.generation == generation {
		resources.cancel()
	}
	if resource := e.proxyResources.Load(); resource != nil && resource.generation == generation {
		resource.cancel()
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if generation == 0 || generation != e.last.Generation {
		return Snapshot{Generation: generation, State: "absent", Code: "VPN_GENERATION_UNKNOWN"}
	}
	return e.stopLocked("")
}

func (e *Engine) stopLocked(code string) Snapshot {
	e.sessionMode = nil
	e.nodeGraph.retire()
	e.nodeGraph = nil
	if attempt := e.startup.Load(); attempt != nil {
		attempt.state.Store(startCancelled)
	}
	if e.applied {
		tunnel.OnSuspend()
	}
	e.closeController()
	e.closeErr = errors.Join(e.closeErr, e.releaseRuleResources())
	e.closeErr = errors.Join(e.closeErr, e.releaseGeoResources())
	e.cancelProxyResources()
	e.requests.stop()
	e.health.stop()
	protectionResult := e.protected.Unregister(e.last.Generation)
	if e.transport != nil {
		e.closeErr = errors.Join(e.closeErr, e.transport.Close())
		e.transport = nil
	}
	if e.applied {
		statistic.DefaultManager.Range(func(conn statistic.Tracker) bool {
			e.closeErr = errors.Join(e.closeErr, conn.Close())
			return true
		})
		mapper := resolver.DefaultHostMapper
		defaults, err := config.Parse(nil)
		if err == nil {
			defaults.Profile.StoreSelected = false
			err = executor.ApplyConfigSuspended(defaults, true)
			if !bindingsReady(defaults) {
				err = errors.Join(err, errors.New("VPN reset did not release listeners"))
			}
		}
		if mapper != nil {
			mapper.StoreFakePoolState()
		}
		e.closeErr = errors.Join(e.closeErr, err)
		e.applied = false
	}
	if protectionResult == protection.Busy {
		protectionResult = e.protected.Unregister(e.last.Generation)
	}
	e.last.State, e.last.Code = "stopped", code
	if e.closeErr != nil {
		e.last.State, e.last.Code = "cleanup-failed", "VPN_RELEASE_FAILED"
	} else if protectionResult != protection.Success && protectionResult != protection.Inactive {
		e.last.State, e.last.Code = "cleanup-failed", "VPN_PROTECTION_RELEASE_PENDING"
	}
	if e.last.State == "stopped" && e.networkLease != nil {
		e.networkLease.Release()
		e.networkLease = nil
	}
	return e.last
}

func (e *Engine) Query(generation uint64) Snapshot {
	e.mu.Lock()
	defer e.mu.Unlock()
	if generation == 0 || generation != e.last.Generation {
		return Snapshot{Generation: generation, State: "absent", Code: "VPN_GENERATION_UNKNOWN"}
	}
	if e.transport != nil && e.transport.Err() != nil {
		return Snapshot{Generation: generation, State: "failed", Code: "VPN_TUN_IO_FAILED"}
	}
	return e.last
}
