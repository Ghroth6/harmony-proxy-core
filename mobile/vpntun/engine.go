//go:build with_gvisor

package vpntun

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"

	"github.com/metacubex/mihomo/config"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/hub/executor"
	"github.com/metacubex/mihomo/listener"
	"github.com/metacubex/mihomo/mobile/protection"
	"github.com/metacubex/mihomo/tunnel"
	"github.com/metacubex/mihomo/tunnel/statistic"
)

type Snapshot struct {
	Generation uint64 `json:"generation"`
	State      string `json:"state"`
	Code       string `json:"code"`
}

// Engine serializes ownership of the process-wide Mihomo configuration and TUN.
// Use one Engine per library process.
type Engine struct {
	mu        sync.Mutex
	protected *protection.Gate
	home      string
	last      Snapshot
	transport *Transport
	applied   bool
	closeErr  error
	requests  subscriptionRequests
}

func NewEngine(gate *protection.Gate) *Engine {
	return &Engine{protected: gate}
}

// Start consumes the device. The configuration bytes are the effective input
// selected by the application for this operation.
func (e *Engine) Start(generation uint64, device PacketDevice, input []byte, options Options) Snapshot {
	e.mu.Lock()
	defer e.mu.Unlock()
	if generation != 0 && generation == e.last.Generation {
		if result := rejectDevice(generation, device, ""); result.State == "cleanup-failed" {
			return result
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
	if !e.protected.Ready(generation) {
		return e.failStart(device, "VPN_PROTECTION_UNAVAILABLE")
	}
	if len(bytes.TrimSpace(input)) == 0 {
		return e.failStart(device, "VPN_CONFIG_INVALID")
	}
	if _, err := parseOptions(options); err != nil {
		return e.failStart(device, "VPN_TUN_OPTIONS_INVALID")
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
	raw, err := config.UnmarshalRawConfig(input)
	if err != nil {
		return e.failStart(device, "VPN_CONFIG_INVALID")
	}
	if raw.RedirPort != 0 || raw.TProxyPort != 0 || raw.IPTables.Enable {
		return e.failStart(device, "VPN_TRANSPARENT_LISTENER_UNSUPPORTED")
	}
	// System capture and physical interface selection belong to the platform.
	raw.Interface, raw.RoutingMark = "", 0
	raw.Tun.Enable, raw.Tun.AutoRoute, raw.Tun.AutoDetectInterface = false, false, false
	raw.Listeners = supportedVpnListeners(raw.Listeners)
	configuration, err := config.ParseRawConfig(raw)
	if err != nil {
		return e.failStart(device, "VPN_CONFIG_INVALID")
	}
	e.applied = true
	executor.ApplyConfig(configuration, true)
	if !bindingsReady(configuration) {
		e.last = rejectDevice(generation, device, "VPN_LISTENER_NOT_READY")
		if e.last.State == "cleanup-failed" {
			e.closeErr = errors.New("VPN descriptor release failed")
		}
		return e.stopLocked(e.last.Code)
	}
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
	e.last = Snapshot{Generation: generation, State: "running"}
	return e.last
}

func supportedVpnListeners(listeners []map[string]any) []map[string]any {
	kept := make([]map[string]any, 0, len(listeners))
	for _, item := range listeners {
		switch item["type"] {
		case "redir", "tproxy", "tun":
			continue
		}
		kept = append(kept, item)
	}
	return kept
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
	return listener.InboundListenersReady(cfg.Listeners)
}

func rejectDevice(generation uint64, device PacketDevice, code string) Snapshot {
	if err := device.Close(); err != nil {
		return Snapshot{Generation: generation, State: "cleanup-failed", Code: "VPN_DESCRIPTOR_RELEASE_FAILED"}
	}
	return Snapshot{Generation: generation, State: "stopped", Code: code}
}

func (e *Engine) failStart(device PacketDevice, code string) Snapshot {
	e.last = rejectDevice(e.last.Generation, device, code)
	if e.last.State == "cleanup-failed" {
		e.closeErr = errors.New("VPN descriptor release failed")
	}
	return e.stopLocked(e.last.Code)
}

func (e *Engine) Stop(generation uint64) Snapshot {
	e.mu.Lock()
	defer e.mu.Unlock()
	if generation == 0 || generation != e.last.Generation {
		return Snapshot{Generation: generation, State: "absent", Code: "VPN_GENERATION_UNKNOWN"}
	}
	return e.stopLocked("")
}

func (e *Engine) stopLocked(code string) Snapshot {
	if e.applied {
		tunnel.OnSuspend()
	}
	e.requests.stop()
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
		defaults, err := config.Parse(nil)
		if err == nil {
			executor.ApplyConfig(defaults, true)
			tunnel.OnSuspend()
			if !bindingsReady(defaults) {
				err = errors.New("VPN reset did not release listeners")
			}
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
