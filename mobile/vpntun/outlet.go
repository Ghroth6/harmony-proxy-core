//go:build with_gvisor

package vpntun

import (
	"strings"
	"unicode"

	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/tunnel"
	"github.com/metacubex/mihomo/tunnel/statistic"
)

type Outlet struct {
	provider        string
	ProfileRevision uint64  `json:"profileRevision"`
	Kind            string  `json:"kind"`
	Name            string  `json:"name,omitempty"`
	DelayMs         *uint16 `json:"delayMs,omitempty"`
}

// Coalesce rules with the same target only within a segment bounded by MATCH.
// Top-level rule wrappers can be toggled at runtime without reloading the profile.
type outletRule struct {
	target        string
	final         bool
	alwaysEnabled bool
	wrappers      []C.RuleWrapper
}

func (entry *outletRule) add(rule C.Rule) {
	if wrapper, ok := rule.(C.RuleWrapper); ok {
		entry.wrappers = append(entry.wrappers, wrapper)
	} else {
		entry.alwaysEnabled = true
	}
}

func (entry *outletRule) enabled() bool {
	if entry.alwaysEnabled {
		return true
	}
	for _, wrapper := range entry.wrappers {
		if !wrapper.IsDisabled() {
			return true
		}
	}
	return false
}

func outletRules(rules []C.Rule) []outletRule {
	seen := make(map[string]int)
	var directory []outletRule
	for _, rule := range rules {
		name := rule.Adapter()
		if rule.RuleType() == C.SubRules {
			name = ""
		}
		final := rule.RuleType() == C.MATCH
		at, found := seen[name]
		if final || !found {
			at = len(directory)
			directory = append(directory, outletRule{target: name, final: final})
			seen[name] = at
		}
		directory[at].add(rule)
		if final {
			// A UDP flow can fall through a MATCH with a TCP-only outbound.
			// Disabling a MATCH also makes later rules reachable.
			seen = make(map[string]int)
		}
	}
	return append(directory, outletRule{target: "DIRECT", final: true, alwaysEnabled: true})
}

// Only a selector chooses a fixed member independent of connection
// metadata. Unwrap with touch=false so a dashboard refresh never starts
// a health check or changes which member the running configuration uses.
func fixedOutlet(proxy C.Proxy) C.Proxy {
	for n := 0; n < 32 && proxy != nil; n++ {
		switch proxy.Type() {
		case C.Selector:
			proxy = proxy.Unwrap(nil, false)
		case C.LoadBalance, C.Fallback, C.URLTest, C.Relay, C.Pass, C.PassRule, C.Rematch, C.Compatible:
			return nil
		default:
			return proxy
		}
	}
	return nil
}

func recordedOutletDelay(proxy C.Proxy) *uint16 {
	var latest C.DelayHistory
	history := proxy.DelayHistory()
	if len(history) > 0 {
		latest = history[len(history)-1]
	}
	for _, state := range proxy.ExtraDelayHistories() {
		if len(state.History) == 0 {
			continue
		}
		last := state.History[len(state.History)-1]
		if last.Time.After(latest.Time) {
			latest = last
		}
	}
	if latest.Delay == 0 {
		return nil
	}
	return &latest.Delay
}

// A profile reload or mode change can leave streams on their previous route.
// Verify a predicted outlet against the tracker before presenting it as unique.
func reconcileOutlet(out Outlet) Outlet {
	if out.Kind == "split" {
		return out
	}
	name, provider := out.Name, out.provider
	inspected, uncertain, split := 0, false, false
	statistic.DefaultManager.Range(func(tracker statistic.Tracker) bool {
		if inspected == 128 {
			uncertain = true
			return false
		}
		inspected++
		info := tracker.Info()
		if len(info.Chain) == 0 || info.Chain[0] == "" {
			uncertain = true
			return true
		}
		currentProvider := ""
		if len(info.ProviderChain) > 0 {
			currentProvider = info.ProviderChain[0]
		}
		if name == "" {
			name, provider = info.Chain[0], currentProvider
		}
		split = name != info.Chain[0] || provider != currentProvider
		return !split
	})
	if split {
		return Outlet{ProfileRevision: out.ProfileRevision, Kind: "split"}
	}
	if uncertain {
		return Outlet{ProfileRevision: out.ProfileRevision, Kind: "unknown"}
	}
	return out
}

func (e *Engine) currentOutlet() Outlet {
	result := Outlet{ProfileRevision: e.profileRevision, Kind: "unknown"}
	graph := e.nodeGraph
	if graph == nil || graph.config == nil {
		return result
	}
	// A named listener or tunnel can explicitly route around the mode/rules.
	if len(graph.config.Listeners) != 0 || len(graph.config.Tunnels) != 0 {
		return result
	}
	var destination C.Proxy
	switch tunnel.Mode() {
	case tunnel.Direct:
		destination = graph.config.Proxies["DIRECT"]
	case tunnel.Global:
		destination = fixedOutlet(graph.config.Proxies["GLOBAL"])
	default:
		if graph.outletRules == nil {
			graph.outletRules = outletRules(graph.config.Rules)
		}
		for _, rule := range graph.outletRules {
			if !rule.enabled() {
				continue
			}
			root := graph.config.Proxies[rule.target]
			leaf := fixedOutlet(root)
			if leaf == nil {
				return result
			}
			if destination != nil && leaf != destination {
				result.Kind = "split"
				return result
			}
			destination = leaf
			if rule.final && root.SupportUDP() {
				break
			}
		}
	}
	if destination == nil {
		return result
	}
	name := destination.Name()
	if len(name) == 0 || len(name) > 256 || strings.ContainsFunc(name, unicode.IsControl) {
		return result
	}
	result.provider = destination.ProxyInfo().ProviderName
	result.Kind, result.Name, result.DelayMs = "single", name, recordedOutletDelay(destination)
	return result
}
