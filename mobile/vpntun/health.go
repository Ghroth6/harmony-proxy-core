//go:build with_gvisor

package vpntun

import (
	"context"
	"slices"
	"sort"
	"sync"

	"github.com/metacubex/mihomo/adapter/provider"
	P "github.com/metacubex/mihomo/constant/provider"
)

type NodeHealthTarget struct {
	provider.HealthTarget
	Provider string                        `json:"provider"`
	Members  []provider.HealthMemberResult `json:"members"`
}

type NodeHealthBatch struct {
	ID      uint64             `json:"id"`
	Scope   string             `json:"scope"`
	Name    string             `json:"name"`
	State   string             `json:"state"`
	Targets []NodeHealthTarget `json:"targets"`
}

type healthSource interface {
	Name() string
	HealthTargets() []provider.HealthTarget
	CheckHealth(context.Context) []provider.HealthTargetResult
}

type healthKey struct{ scope, name string }

type healthWork struct {
	batch  NodeHealthBatch
	cancel context.CancelFunc
}

// The run owns each check and the latest outcome for an available object.
// Retire these borrowers before applying or releasing the proxy graph.
type nodeHealth struct {
	mu     sync.Mutex
	work   sync.WaitGroup
	next   uint64
	latest map[healthKey]healthWork
}

func healthTargets(sources []P.ProxyProvider) []NodeHealthTarget {
	out := []NodeHealthTarget{}
	seen := make(map[string]bool)
	for _, item := range sources {
		if seen[item.Name()] {
			continue
		}
		seen[item.Name()] = true
		if source, ok := item.(healthSource); ok {
			for _, target := range source.HealthTargets() {
				out = append(out, NodeHealthTarget{HealthTarget: target, Provider: source.Name(),
					Members: []provider.HealthMemberResult{}})
			}
		}
	}
	return out
}

func (e *Engine) nodeHealthSources(req NodeRequest) ([]P.ProxyProvider, string) {
	graph := e.nodeGraph
	switch req.CheckScope {
	case "group":
		group := graph.config.Proxies[req.Group]
		if group == nil || !visibleGroup(group) {
			return nil, "NODES_CHECK_UNAVAILABLE"
		}
		live := group.Adapter().(nodeGroup)
		if snapshotGroup(group, live).Revision != req.Revision {
			return nil, "NODES_LIST_CHANGED"
		}
		return live.Providers(), ""
	case "provider":
		source := graph.config.Providers[req.Group]
		if source == nil || source.VehicleType() == P.Compatible {
			return nil, "NODES_CHECK_UNAVAILABLE"
		}
		return []P.ProxyProvider{source}, ""
	default:
		return nil, "NODES_ARGUMENTS"
	}
}

func (h *nodeHealth) start(key healthKey, sources []P.ProxyProvider) string {
	unique := make([]P.ProxyProvider, 0, len(sources))
	seen := make(map[string]bool)
	for _, source := range sources {
		if !seen[source.Name()] {
			unique = append(unique, source)
			seen[source.Name()] = true
		}
	}
	sources = unique
	targets := healthTargets(sources)
	if len(targets) == 0 {
		return "NODES_CHECK_UNAVAILABLE"
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if prior, found := h.latest[key]; found && prior.cancel != nil {
		return ""
	}
	if h.next >= maxProfileRevision {
		return "NODES_CHECK_UNAVAILABLE"
	}
	if h.latest == nil {
		h.latest = make(map[healthKey]healthWork)
	}
	h.next++
	ctx, cancel := context.WithCancel(context.Background())
	batch := NodeHealthBatch{ID: h.next, Scope: key.scope, Name: key.name, State: "running", Targets: targets}
	h.latest[key] = healthWork{batch: batch, cancel: cancel}
	h.work.Add(1)
	go h.measure(ctx, key, batch, sources)
	return ""
}

func (h *nodeHealth) measure(ctx context.Context, key healthKey, batch NodeHealthBatch, sources []P.ProxyProvider) {
	defer h.work.Done()
	batch.Targets = slices.Clone(batch.Targets)
	var checks sync.WaitGroup
	results := make([][]provider.HealthTargetResult, len(sources))
	for index, item := range sources {
		index := index
		if source, ok := item.(healthSource); ok {
			checks.Add(1)
			go func() {
				defer checks.Done()
				results[index] = source.CheckHealth(ctx)
			}()
		}
	}
	checks.Wait()
	for i, target := range batch.Targets {
		for index, source := range sources {
			if source.Name() == target.Provider {
				for _, measured := range results[index] {
					if measured.URL == target.URL {
						batch.Targets[i].Members = measured.Members
					}
				}
			}
		}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	batch.State = "finished"
	if ctx.Err() != nil {
		batch.State = "cancelled"
	}
	active := h.latest[key]
	active.cancel()
	h.latest[key] = healthWork{batch: batch}
}

func (h *nodeHealth) cancel(key healthKey, id uint64) string {
	h.mu.Lock()
	defer h.mu.Unlock()
	active, ok := h.latest[key]
	if !ok || active.batch.ID != id {
		return "NODES_CHECK_CHANGED"
	}
	if active.cancel != nil {
		active.cancel()
	}
	return ""
}

func (h *nodeHealth) snapshot() []NodeHealthBatch {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]NodeHealthBatch, 0, len(h.latest))
	for _, entry := range h.latest {
		out = append(out, entry.batch)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (h *nodeHealth) stop() {
	h.mu.Lock()
	for _, entry := range h.latest {
		if entry.cancel != nil {
			entry.cancel()
		}
	}
	h.mu.Unlock()
	h.work.Wait()
	h.mu.Lock()
	h.latest = nil
	h.mu.Unlock()
}
