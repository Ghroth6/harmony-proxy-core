//go:build with_gvisor

package vpntun

import (
	"time"

	"github.com/metacubex/mihomo/tunnel/statistic"
)

type TrafficSample struct {
	ElapsedMs     int64  `json:"elapsedMs"`
	UploadBytes   int64  `json:"uploadBytes"`
	DownloadBytes int64  `json:"downloadBytes"`
	Outlet        Outlet `json:"outlet"`
}

type TrafficObservation struct {
	SchemaVersion int            `json:"schemaVersion"`
	Generation    uint64         `json:"generation"`
	Code          string         `json:"code"`
	Sample        *TrafficSample `json:"sample,omitempty"`
}

type trafficBaseline struct {
	startedAt time.Time
	upload    int64
	download  int64
}

func newTrafficBaseline() trafficBaseline {
	up, down := statistic.DefaultManager.Total()
	return trafficBaseline{startedAt: time.Now(), upload: up, download: down}
}

// Traffic reports the fixed Mihomo tracker's bytes since this run activated.
// It uses a read-only baseline and does not reset global or same-run reload
// counts. A missing, transitioning or unhealthy run carries no sample.
func (e *Engine) Traffic(generation uint64) TrafficObservation {
	result := TrafficObservation{SchemaVersion: 1, Generation: generation, Code: "TRAFFIC_RUN_UNAVAILABLE"}
	if !e.mu.TryLock() {
		return result
	}
	defer e.mu.Unlock()
	attempt := e.startup.Load()
	if generation == 0 || generation != e.last.Generation || e.last.State != "running" || attempt == nil ||
		attempt.generation != generation || attempt.state.Load() != startCommitted || e.traffic.startedAt.IsZero() ||
		(e.transport != nil && e.transport.Err() != nil) {
		return result
	}
	up, down := statistic.DefaultManager.Total()
	base := e.traffic
	const maxSafe = 1<<53 - 1
	upBytes, downBytes := up-base.upload, down-base.download
	elapsed := time.Since(base.startedAt).Milliseconds()
	if up < base.upload || down < base.download || base.upload < 0 || base.download < 0 ||
		upBytes > maxSafe || downBytes > maxSafe || elapsed < 0 || elapsed > maxSafe {
		result.Code = "TRAFFIC_COUNTER_UNAVAILABLE"
		return result
	}
	result.Code = ""
	outlet := e.currentOutlet()
	if outlet.Kind == "unknown" && observedSplit() {
		outlet.Kind = "split"
	}
	result.Sample = &TrafficSample{ElapsedMs: elapsed, UploadBytes: upBytes, DownloadBytes: downBytes, Outlet: outlet}
	return result
}
