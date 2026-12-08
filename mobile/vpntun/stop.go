//go:build with_gvisor

package vpntun

import (
	"context"
	"errors"
	"net"
	"time"

	"github.com/metacubex/mihomo/component/resolver"
	"github.com/metacubex/mihomo/config"
	"github.com/metacubex/mihomo/dns"
	"github.com/metacubex/mihomo/hub/executor"
	"github.com/metacubex/mihomo/listener"
	"github.com/metacubex/mihomo/mobile/network"
	"github.com/metacubex/mihomo/mobile/protection"
	"github.com/metacubex/mihomo/tunnel"
	"github.com/metacubex/mihomo/tunnel/statistic"
)

// A timed out caller leaves the same cleanup in charge of the old resources.
// Closing done publishes the result; only an engine caller publishes e.last.
type runCleanup struct {
	done       chan struct{}
	err        error
	mapper     resolver.Enhancer
	saveErr    error
	protection int32
	final      Snapshot // under Engine.mu
}

func pendingStop(generation uint64) Snapshot {
	return Snapshot{Generation: generation, State: "cleanup-failed", Code: "VPN_CALLBACKS_PENDING"}
}

// Interrupt the published resources even if a concurrent revision owns Engine.mu.
// Stop joins this work before another generation can use process-wide listeners.
func (attempt *startup) interrupt(e *Engine) {
	attempt.interruptOnce.Do(func() {
		attempt.state.Store(startCancelled)
		applied := attempt.applied.Load()
		if applied {
			tunnel.OnSuspend()
		}
		if transport := attempt.transport.Load(); transport != nil {
			transport.router.seal()
			transport.cancel(context.Canceled)
		}
		attempt.flow.Seal()
		_ = e.protected.Unregister(attempt.generation)
		e.requests.cancelAll()
		e.health.cancelAll()
		control := attempt.controller.Load()
		go func() {
			defer close(attempt.interrupted)
			if !applied {
				return
			}
			controller := closeAsync(control.CloseListeners)
			ports := closeAsync(listener.CloseMobileIngress)
			dnsPort := closeAsync(dns.CloseMobileServer)
			var err error
			statistic.DefaultManager.Range(func(c statistic.Tracker) bool {
				if closeErr := c.Close(); closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
					err = errors.Join(err, closeErr)
				}
				return true
			})
			attempt.interruptErr = errors.Join(err, <-ports, <-controller, <-dnsPort)
		}()
	})
}

func (e *Engine) cleanupJobLocked() *runCleanup {
	job := e.cleanup
	generation := e.last.Generation
	if job == nil {
		job = e.beginStopLocked()
	} else if job.final.Code == "VPN_PROTECTION_RELEASE_PENDING" || job.final.Code == "VPN_FAKEIP_SAVE_PENDING" {
		job = &runCleanup{done: make(chan struct{}), mapper: job.mapper}
		e.cleanup = job
		go job.finish(e.protected, generation, e.networkLease)
	}
	return job
}

func (e *Engine) stopLocked(code string) Snapshot {
	generation := e.last.Generation
	job := e.cleanupJobLocked()
	// Query, repeated Stop and rejected Start calls can all proceed while an
	// adapter or a native close is still unwinding.
	e.mu.Unlock()
	timer := time.NewTimer(e.stopTimeout)
	select {
	case <-job.done:
	case <-timer.C:
	}
	timer.Stop()
	e.mu.Lock()
	return e.confirmCleanupLocked(job, generation, code)
}

func (e *Engine) confirmCleanupLocked(job *runCleanup, generation uint64, code string) Snapshot {
	if e.cleanup != job {
		return job.final
	}
	select {
	case <-job.done:
		result := Snapshot{Generation: generation, State: "stopped", Code: code}
		if job.err != nil {
			result.State, result.Code = "cleanup-failed", "VPN_RELEASE_FAILED"
		} else if job.saveErr != nil {
			result.State, result.Code = "cleanup-failed", "VPN_FAKEIP_SAVE_PENDING"
		} else if job.protection != protection.Success && job.protection != protection.Inactive {
			result.State, result.Code = "cleanup-failed", "VPN_PROTECTION_RELEASE_PENDING"
		} else {
			e.networkLease = nil
			e.startup.Load().released.Store(true)
		}
		job.final = result
		e.last = result
	default:
		// The worker still owns these resources. A retry observes this job.
	}
	return e.last
}

func (e *Engine) beginStopLocked() *runCleanup {
	gen := e.last.Generation
	e.last = pendingStop(gen)
	e.sessionMode = nil
	attempt := e.startup.Load()
	attempt.interrupt(e)
	applied, flow, transport := e.applied, e.flowRun, e.transport
	if applied {
		tunnel.OnSuspend()
	}
	if transport != nil {
		transport.router.seal()
		transport.cancel(context.Canceled)
	}
	if flow != nil {
		flow.Seal()
	}
	e.requests.cancelAll()
	e.health.cancelAll()
	if r := e.ruleResources.Load(); r != nil {
		r.cancel()
	}
	if r := e.geoResources.Load(); r != nil {
		r.cancel()
	}
	e.cancelProxyResources()
	_ = e.protected.Unregister(gen)
	control, graph, lease := e.controller, e.nodeGraph, e.networkLease
	e.controller, e.nodeGraph, e.transport = nil, nil, nil
	e.applied = false
	job := &runCleanup{done: make(chan struct{}), err: e.closeErr}
	e.cleanup = job

	go func() {
		// Listener ownership and flow interruption are independent: a slow
		// upstream Close or panel update must not delay releasing proxy ports.
		controller := closeAsync(control.Close)
		var ingress, dnsPort <-chan error
		if applied {
			// A configuration already being applied at the fence may have bound a late listener.
			ingress = closeAsync(listener.CloseMobileIngress)
			dnsPort = closeAsync(dns.CloseMobileServer)
		}
		if transport != nil {
			job.err = errors.Join(job.err, transport.Close())
		}
		e.requests.work.Wait()
		e.health.stop()
		<-attempt.interrupted
		job.err = errors.Join(job.err, <-controller, attempt.interruptErr)
		if applied {
			job.err = errors.Join(job.err, <-ingress, <-dnsPort)
		}
		if flow != nil {
			job.err = errors.Join(job.err, flow.Wait())
		}
		graph.retire()
		job.err = errors.Join(job.err, e.releaseRuleResources(), e.releaseGeoResources())
		if applied {
			job.mapper = resolver.DefaultHostMapper
			job.err = errors.Join(job.err, resetStoppedConfig())
		}
		job.finish(e.protected, gen, lease)
	}()
	return job
}

func closeAsync(closeResource func() error) <-chan error {
	done := make(chan error, 1)
	go func() { done <- closeResource() }()
	return done
}

func resetStoppedConfig() error {
	defaults, err := config.Parse(nil)
	if err == nil {
		defaults.Profile.StoreSelected = false
		err = executor.ApplyConfigSuspended(defaults, true)
		if !bindingsReady(defaults) {
			err = errors.Join(err, errors.New("VPN reset did not release listeners"))
		}
	}
	return err
}

func (job *runCleanup) finish(gate *protection.Gate, generation uint64, lease *network.Lease) {
	if job.mapper != nil {
		job.saveErr = job.mapper.StoreFakePoolState()
		if job.saveErr == nil {
			job.mapper = nil
		}
	}
	job.protection = gate.Unregister(generation)
	if job.err == nil && job.saveErr == nil && (job.protection == protection.Success || job.protection == protection.Inactive) && lease != nil {
		lease.Release()
	}
	close(job.done)
}
