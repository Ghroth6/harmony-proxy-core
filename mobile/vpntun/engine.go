//go:build with_gvisor

package vpntun

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/mihomo/config"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/dns"
	"github.com/metacubex/mihomo/hub/route"
	"github.com/metacubex/mihomo/listener"
	"github.com/metacubex/mihomo/mobile/network"
	"github.com/metacubex/mihomo/mobile/profile"
	"github.com/metacubex/mihomo/mobile/protection"
	"github.com/metacubex/mihomo/tunnel"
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
	generation    uint64
	state         atomic.Uint32
	flow          *tunnel.Run
	applied       atomic.Bool
	released      atomic.Bool
	transport     atomic.Pointer[Transport]
	controller    atomic.Pointer[route.MobileController]
	interruptOnce sync.Once
	interrupted   chan struct{}
	interruptErr  error
	prepareOnce   sync.Once
	prepared      chan struct{}
}

// Engine serializes ownership of the process-wide Mihomo configuration.
// Use one Engine per library process.
type Engine struct {
	mu              engineMutex
	protected       *protection.Gate
	home            string
	last            Snapshot
	flowRun         *tunnel.Run
	cleanup         *runCleanup
	transport       *Transport
	applied         bool
	stopTimeout     time.Duration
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

// A timed stop must also bound admission behind a concurrent configuration operation.
type engineMutex chan struct{}

func (m engineMutex) Lock()   { m <- struct{}{} }
func (m engineMutex) Unlock() { <-m }
func (m engineMutex) TryLock() bool {
	select {
	case m <- struct{}{}:
		return true
	default:
		return false
	}
}
func (m engineMutex) lockBefore(timer *time.Timer) bool {
	select {
	case m <- struct{}{}:
		return true
	case <-timer.C:
		return false
	}
}

func NewEngine(gate *protection.Gate) *Engine {
	return &Engine{mu: make(engineMutex, 1), protected: gate, stopTimeout: 3 * time.Second}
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
	attempt := e.startup.Load()
	if attempt != nil && generation > attempt.generation && attempt.state.Load() == startCancelled && !attempt.released.Load() {
		if !e.mu.TryLock() {
			return rejectDevice(generation, device, "VPN_RUN_BUSY")
		}
	} else {
		e.mu.Lock()
	}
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
	e.cleanup = nil
	e.flowRun = tunnel.NewRun()
	e.last = Snapshot{Generation: generation, State: "stopped"}
	e.profileRevision = 0
	e.sessionMode = nil
	attempt = &startup{generation: generation, flow: e.flowRun, interrupted: make(chan struct{}), prepared: make(chan struct{})}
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
	raw, code := decodeRunProfile(input, vpn, "VPN_CONFIG_INVALID")
	if code != "" {
		return e.failStart(device, code)
	}
	if vpn {
		if _, err := parseOptions(options); err != nil {
			return e.failStart(device, "VPN_TUN_OPTIONS_INVALID")
		}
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
	plan, code := e.planRunProfile(options.ConfigurationID, raw)
	if code != "" {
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
	codes := activationCodes{"VPN_START_CANCELLED", "VPN_CONFIG_INVALID", "VPN_LISTENER_NOT_READY"}
	if code := e.applyRunProfile(plan, 1, attempt, codes); code != "" {
		return e.failStart(device, code)
	}
	if vpn {
		var err error
		e.transport, err = Open(context.Background(), device, options, e.flowRun)
		if err != nil {
			var failure *openFailure
			if errors.As(err, &failure) {
				e.closeErr = errors.Join(e.closeErr, failure.cleanup)
			}
			return e.stopLocked("VPN_TUN_START_FAILED")
		}
		attempt.transport.Store(e.transport)
		if e.transport.Err() != nil {
			return e.stopLocked("VPN_TUN_IO_FAILED")
		}
	}
	if !e.commitRunProfile(attempt, 1) {
		return e.stopLocked("VPN_START_CANCELLED")
	}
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
	attempt := e.startup.Load()
	if generation == 0 || attempt == nil || generation != attempt.generation {
		return Snapshot{Generation: generation, State: "absent", Code: "VPN_GENERATION_UNKNOWN"}
	}
	deadline := time.Now().Add(e.stopTimeout)
	attempt.interrupt(e)
	if resources := e.ruleResources.Load(); resources != nil && resources.generation == generation {
		resources.cancel()
	}
	if resources := e.geoResources.Load(); resources != nil && resources.generation == generation {
		resources.cancel()
	}
	if resource := e.proxyResources.Load(); resource != nil && resource.generation == generation {
		resource.cancel()
	}
	attempt.prepareOnce.Do(func() {
		go func() {
			e.mu.Lock()
			if e.startup.Load() == attempt && e.cleanup == nil {
				e.beginStopLocked()
			}
			e.mu.Unlock()
			close(attempt.prepared)
		}()
	})
	timer := time.NewTimer(time.Until(deadline))
	defer timer.Stop()
	select {
	case <-attempt.prepared:
	case <-timer.C:
		return pendingStop(generation)
	}
	if !e.mu.lockBefore(timer) {
		return pendingStop(generation)
	}
	if e.startup.Load() != attempt {
		e.mu.Unlock()
		return Snapshot{Generation: generation, State: "absent", Code: "VPN_GENERATION_UNKNOWN"}
	}
	job := e.cleanupJobLocked()
	e.mu.Unlock()
	select {
	case <-job.done:
	case <-timer.C:
		return pendingStop(generation)
	}
	if !e.mu.lockBefore(timer) {
		return pendingStop(generation)
	}
	defer e.mu.Unlock()
	return e.confirmCleanupLocked(job, generation, "")
}

func (e *Engine) Query(generation uint64) Snapshot {
	attempt := e.startup.Load()
	if attempt != nil && attempt.generation == generation && attempt.state.Load() == startCancelled {
		if !e.mu.TryLock() {
			return pendingStop(generation)
		}
	} else {
		e.mu.Lock()
	}
	defer e.mu.Unlock()
	if generation == 0 || generation != e.last.Generation {
		return Snapshot{Generation: generation, State: "absent", Code: "VPN_GENERATION_UNKNOWN"}
	}
	if e.last.State == "running" && e.transport != nil && e.transport.Err() != nil {
		return Snapshot{Generation: generation, State: "failed", Code: "VPN_TUN_IO_FAILED"}
	}
	return e.last
}
