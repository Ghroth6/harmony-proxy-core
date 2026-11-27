//go:build with_gvisor

package vpntun

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"

	"github.com/metacubex/mihomo/adapter/outboundgroup"
	"github.com/metacubex/mihomo/adapter/provider"
	"github.com/metacubex/mihomo/config"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/metacubex/mihomo/tunnel"
	"github.com/metacubex/mihomo/tunnel/statistic"
)

// NodePreferenceStore belongs to the application. The engine supplies the
// private home and the identity captured at start, under the run lock.
type NodePreferenceStore interface {
	Read(home, configurationID string) (map[string]string, error)
	Write(home, configurationID string, preferences map[string]string) error
}

type NodeRequest struct {
	Generation      uint64 `json:"generation"`
	ProfileRevision uint64 `json:"profileRevision"`
	ConfigurationID string `json:"configurationId"`
	Action          string `json:"action"`
	Group           string `json:"group"`
	Member          string `json:"member"`
	Revision        string `json:"revision"`
	CheckScope      string `json:"checkScope"`
	CheckID         uint64 `json:"checkId"`
}

type NodeReply struct {
	Generation      uint64            `json:"generation"`
	ProfileRevision uint64            `json:"profileRevision"`
	Code            string            `json:"code"`
	Selected        bool              `json:"selected"`
	Changed         bool              `json:"changed"`
	Persistence     string            `json:"persistence"`
	Closed          int               `json:"closed"`
	CloseFailed     int               `json:"closeFailed"`
	StoreSelected   bool              `json:"storeSelected"`
	Groups          []NodeGroup       `json:"groups"`
	Providers       []NodeProvider    `json:"providers"`
	HealthChecks    []NodeHealthBatch `json:"healthChecks"`
}

type NodeGroup struct {
	Name          string             `json:"name"`
	Type          string             `json:"type"`
	Now           string             `json:"now"`
	Revision      string             `json:"revision"`
	Members       []NodeMember       `json:"members"`
	HealthTargets []NodeHealthTarget `json:"healthTargets"`
}

type NodeMember struct {
	Name        string  `json:"name"`
	Provider    string  `json:"provider"`
	Kind        string  `json:"kind"`
	Selectable  bool    `json:"selectable"`
	DelayMs     *uint16 `json:"delayMs,omitempty"`
	DelayFailed bool    `json:"delayFailed,omitempty"`
}

type NodeProvider struct {
	Name          string             `json:"name"`
	Type          string             `json:"type"`
	Version       uint32             `json:"version"`
	Count         int                `json:"count"`
	UpdatedAt     int64              `json:"updatedAt"`
	CheckedAt     int64              `json:"checkedAt"`
	Result        string             `json:"result"`
	HealthTargets []NodeHealthTarget `json:"healthTargets"`
}

type runNodes struct {
	configurationID string
	config          *config.Config
	mu              sync.Mutex
	pending         map[string]string
	restoration     string
}

func (e *Engine) InstallNodePreferences(store NodePreferenceStore) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if store == nil || e.nodeStore != nil || e.last.Generation != 0 {
		return false
	}
	e.nodeStore = store
	return true
}

func (e *Engine) restoreNodePreferences() map[string]string {
	graph := e.nodeGraph
	graph.restoration = "not-requested"
	if e.nodeStore == nil || graph.configurationID == "" {
		return nil
	}
	saved, err := e.nodeStore.Read(e.home, graph.configurationID)
	if err != nil {
		graph.restoration = "restore-failed"
		return nil
	}
	cleaned := false
	for name, member := range saved {
		if proxy := graph.config.Proxies[name]; proxy != nil {
			if group, ok := proxy.Adapter().(*outboundgroup.Selector); ok {
				ready := providersReady(group.Providers())
				if listedNode(group, member) && group.Set(member) == nil {
					continue
				}
				if !ready {
					if graph.pending == nil {
						graph.pending = make(map[string]string)
					}
					graph.pending[name] = member
					continue
				}
			}
		}
		delete(saved, name)
		cleaned = true
	}
	if cleaned {
		return saved
	}
	return nil
}

func (e *Engine) pruneNodePreferences(pruned map[string]string) {
	graph := e.nodeGraph
	if pruned != nil && e.nodeStore.Write(e.home, graph.configurationID, pruned) != nil {
		graph.restoration = "restore-failed"
	}
	if len(graph.pending) == 0 {
		return
	}
	// Every update path publishes through the same provider. Bind to this
	// graph after startup commits, then check again for a racing publication.
	home, store := e.home, e.nodeStore
	refresh := func() { graph.resolvePending(home, store) }
	graph.mu.Lock()
	graph.observeMembers(refresh)
	graph.mu.Unlock()
	refresh()
}
func (g *runNodes) observeMembers(callback func()) {
	for _, source := range g.config.Providers {
		if set, ok := source.(*provider.ProxySetProvider); ok {
			set.SetMembersChanged(callback)
		}
	}
}

// Called with g.mu held. Only unresolved saved names are considered.
func (g *runNodes) takeReadySelections() map[string]string {
	var missing map[string]string
	for name, member := range g.pending {
		group := g.config.Proxies[name].Adapter().(*outboundgroup.Selector)
		ready := providersReady(group.Providers())
		if listedNode(group, member) && group.Set(member) == nil {
			delete(g.pending, name)
		} else if ready {
			if missing == nil {
				missing = make(map[string]string)
			}
			missing[name] = member
			delete(g.pending, name)
		}
	}
	if len(g.pending) == 0 {
		g.observeMembers(nil)
	}
	return missing
}

func (g *runNodes) resolvePending(home string, store NodePreferenceStore) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.pending) == 0 {
		return
	}
	missing := g.takeReadySelections()
	if len(missing) == 0 {
		return
	}
	saved, err := store.Read(home, g.configurationID)
	if err == nil {
		for name, expected := range missing {
			if saved[name] == expected {
				delete(saved, name)
			}
		}
		err = store.Write(home, g.configurationID, saved)
	}
	if err != nil {
		g.restoration = "restore-failed"
	}
}

func (g *runNodes) retire() {
	if g != nil {
		g.mu.Lock()
		defer g.mu.Unlock()
		g.pending = nil
		g.observeMembers(nil)
	}
}

func (g *runNodes) persistence() string {
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.pending) != 0 && g.restoration != "restore-failed" {
		return "restore-pending"
	}
	return g.restoration
}

func listedNode(group *outboundgroup.Selector, member string) bool {
	for _, proxy := range group.ListedProxies(false) {
		if proxy.Name() == member {
			return true
		}
	}
	return false
}

func providersReady(providers []P.ProxyProvider) bool {
	for _, source := range providers {
		if (source.VehicleType() == P.File || source.VehicleType() == P.HTTP) && source.Version() == 0 {
			return false
		}
	}
	return true
}

func (e *Engine) Nodes(request NodeRequest) NodeReply {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := NodeReply{Generation: request.Generation, ProfileRevision: request.ProfileRevision,
		Persistence: "not-requested", Groups: []NodeGroup{}, Providers: []NodeProvider{}, HealthChecks: []NodeHealthBatch{}}
	graph := e.nodeGraph
	activation := e.startup.Load()
	if request.Generation == 0 || request.Generation != e.last.Generation || request.ProfileRevision != e.profileRevision ||
		request.ConfigurationID == "" || graph == nil || request.ConfigurationID != graph.configurationID ||
		e.last.State != "running" || activation == nil || activation.state.Load() != startCommitted ||
		e.transport != nil && e.transport.Err() != nil {
		out.Code = "NODES_RUN_CHANGED"
		return out
	}
	out.StoreSelected = e.nodeStore != nil
	out.Persistence = graph.persistence()
	switch request.Action {
	case "query":
	case "select":
		e.selectNode(graph, request, &out)
	case "health-start":
		if request.CheckID != 0 {
			out.Code = "NODES_ARGUMENTS"
			break
		}
		sources, code := e.nodeHealthSources(request)
		out.Code = code
		if code == "" {
			out.Code = e.health.start(healthKey{request.CheckScope, request.Group}, sources)
		}
	case "health-cancel":
		out.Code = e.health.cancel(healthKey{request.CheckScope, request.Group}, request.CheckID)
	default:
		out.Code = "NODES_ARGUMENTS"
		return out
	}
	out.Groups = visibleGroups(graph.config)
	out.Providers = nodeProviders(graph.config)
	out.HealthChecks = e.health.snapshot()
	return out
}

func (e *Engine) selectNode(graph *runNodes, request NodeRequest, out *NodeReply) {
	proxy := graph.config.Proxies[request.Group]
	if proxy == nil || !visibleGroup(proxy) {
		out.Code = "NODES_GROUP_NOT_SELECTABLE"
		return
	}
	selector, ok := proxy.Adapter().(*outboundgroup.Selector)
	if !ok {
		out.Code = "NODES_GROUP_NOT_SELECTABLE"
		return
	}
	if snapshotGroup(proxy, selector).Revision != request.Revision {
		out.Code = "NODES_LIST_CHANGED"
		return
	}
	// Capture only already tracked connections while this is still the old
	// selection. A newly established connection may already use the new choice.
	related := trackedGroupConnections(request.Group)
	graph.mu.Lock()
	changed, err := selector.SetIfChanged(request.Member)
	if err != nil {
		graph.mu.Unlock()
		out.Code = "NODES_MEMBER_MISSING"
		return
	}
	out.Selected, out.Changed = true, changed
	_, wasPending := graph.pending[request.Group]
	if !changed && !wasPending {
		graph.mu.Unlock()
		return
	}
	if wasPending {
		if !changed {
			selector.ForceSet(request.Member)
		}
		delete(graph.pending, request.Group)
		if len(graph.pending) == 0 {
			graph.observeMembers(nil)
		}
	}
	out.Persistence = "session"
	if e.nodeStore != nil {
		out.Persistence = "failed"
		saved, err := e.nodeStore.Read(e.home, graph.configurationID)
		if err == nil {
			if saved == nil {
				saved = make(map[string]string)
			}
			saved[request.Group] = request.Member
			if e.nodeStore.Write(e.home, graph.configurationID, saved) == nil {
				out.Persistence = "saved"
			}
		}
	}
	graph.mu.Unlock()
	if changed {
		for _, conn := range related {
			if conn.Close() != nil {
				out.CloseFailed++
			} else {
				out.Closed++
			}
		}
	}
}

func trackedGroupConnections(name string) []statistic.Tracker {
	var related []statistic.Tracker
	statistic.DefaultManager.Range(func(conn statistic.Tracker) bool {
		for _, group := range conn.Info().Chain {
			if group == name {
				related = append(related, conn)
				break
			}
		}
		return true
	})
	return related
}

type nodeGroup interface {
	Hidden() bool
	Now() string
	ListedProxies(bool) []C.Proxy
	HealthCheckURL() string
	Providers() []P.ProxyProvider
}

func visibleGroup(proxy C.Proxy) bool {
	group, ok := proxy.Adapter().(nodeGroup)
	mode := tunnel.Mode()
	return ok && !group.Hidden() && mode != tunnel.Direct && (proxy.Name() != "GLOBAL" || mode == tunnel.Global)
}

func visibleGroups(cfg *config.Config) []NodeGroup {
	groups := []NodeGroup{}
	if global := cfg.Proxies["GLOBAL"]; global != nil && visibleGroup(global) {
		groups = append(groups, snapshotGroup(global, global.Adapter().(nodeGroup)))
	}
	// The fixed parser keeps declaration order in this upstream provider.
	if ordered := cfg.Providers[provider.ReservedName]; ordered != nil {
		for _, proxy := range ordered.Proxies() {
			if proxy.Name() != "GLOBAL" && visibleGroup(proxy) {
				groups = append(groups, snapshotGroup(proxy, proxy.Adapter().(nodeGroup)))
			}
		}
	}
	return groups
}

func nodeGroupType(proxy C.Proxy) string {
	switch proxy.Type() {
	case C.Selector:
		return "select"
	case C.URLTest:
		return "url-test"
	case C.Fallback:
		return "fallback"
	case C.LoadBalance:
		return "load-balance"
	default:
		return strings.ToLower(proxy.Type().String())
	}
}

func snapshotGroup(proxy C.Proxy, group nodeGroup) NodeGroup {
	view := NodeGroup{Name: proxy.Name(), Type: nodeGroupType(proxy), Now: group.Now(), Members: []NodeMember{},
		HealthTargets: healthTargets(group.Providers())}
	seen := make(map[string]bool)
	memberKeys := [][3]string{}
	for _, member := range group.ListedProxies(false) {
		kind := "node"
		if _, isGroup := member.Adapter().(nodeGroup); isGroup {
			kind = "group"
		} else if member.Name() == "DIRECT" || member.Name() == "REJECT" || member.Name() == "REJECT-DROP" || member.Name() == "COMPATIBLE" {
			kind = "builtin"
		}
		name := member.Name()
		summary := NodeMember{Name: name, Provider: member.ProxyInfo().ProviderName, Kind: kind, Selectable: proxy.Type() == C.Selector && !seen[name]}
		if target := strings.TrimSpace(group.HealthCheckURL()); target != "" {
			if measured, ok := member.ExtraDelayHistories()[target]; ok && len(measured.History) > 0 {
				last := measured.History[len(measured.History)-1].Delay
				if last > 0 && measured.Alive {
					summary.DelayMs = &last
				} else {
					summary.DelayFailed = true
				}
			}
		}
		view.Members = append(view.Members, summary)
		memberKeys = append(memberKeys, [3]string{name, summary.Provider, kind})
		seen[name] = true
	}
	encoded, _ := json.Marshal(memberKeys)
	view.Revision = fmt.Sprintf("%x", sha256.Sum256(encoded))
	return view
}

func nodeProviders(cfg *config.Config) []NodeProvider {
	out := []NodeProvider{}
	for name, source := range cfg.Providers {
		if source.VehicleType() == P.Compatible {
			continue
		}
		result := "not-checked"
		if source.VehicleType() == P.Inline {
			result = "inline"
		}
		out = append(out, NodeProvider{Name: name, Type: source.VehicleType().String(),
			Version: source.Version(), Count: source.Count(), Result: result, HealthTargets: healthTargets([]P.ProxyProvider{source})})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}
