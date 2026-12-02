//go:build with_gvisor

package vpntun

import (
	"slices"

	"github.com/metacubex/mihomo/component/resource"
	P "github.com/metacubex/mihomo/constant/provider"
)

// ProviderResourceRequest identifies both the running configuration and the provider namespace.
type ProviderResourceRequest struct {
	Category string `json:"category"`
	RunIdentity
	Action    string         `json:"action"`
	Name      string         `json:"name"`
	Attempt   uint64         `json:"attempt"`
	Challenge string         `json:"challenge"`
	Remember  bool           `json:"remember"`
	Window    ProviderWindow `json:"-"`
}

// A bounded window lets callers select the rows they need without serializing the full catalog.
type ProviderWindow struct{ Offset, Limit int }

const MaxProviderRows = 64

type ProviderResourceReceipt struct {
	Category        string                 `json:"category"`
	Generation      uint64                 `json:"generation"`
	ProfileRevision uint64                 `json:"profileRevision"`
	Code            string                 `json:"code"`
	Items           []ProviderResourceItem `json:"items"`
	Total           int                    `json:"-"`
}

type ProxyProviderCounts struct {
	ProxyCount int    `json:"proxyCount"`
	Version    uint32 `json:"version"`
}
type RuleProviderCounts struct {
	RuleCount int `json:"ruleCount"`
}

type ProviderResourceItem struct {
	Name    string `json:"name"`
	Vehicle string `json:"vehicle"`
	*ProxyProviderCounts
	*RuleProviderCounts
	resource.ManagedStatus
}

type managedProvider interface {
	ManagedStatus() resource.ManagedStatus
	RefreshManaged(string, bool) (resource.ManagedStatus, string)
	AbortManaged(string) (resource.ManagedStatus, string)
	CancelManaged(uint64) (resource.ManagedStatus, string)
}

func (e *Engine) ProviderResources(request ProviderResourceRequest) ProviderResourceReceipt {
	out := ProviderResourceReceipt{Category: request.Category, Generation: request.Generation,
		ProfileRevision: request.ProfileRevision, Items: []ProviderResourceItem{}}
	e.mu.Lock()
	if !e.currentRun(request.RunIdentity) {
		e.mu.Unlock()
		out.Code = "RESOURCE_RUN_CHANGED"
		return out
	}
	rules := e.nodeGraph.config.RuleProviders
	var proxies map[string]P.ProxyProvider
	if owner := e.proxyResources.Load(); owner != nil {
		proxies = owner.providers
	}
	e.mu.Unlock()
	switch request.Category {
	case "proxy":
		applyProviderRequest(request, proxies, &out)
	case "rule":
		applyProviderRequest(request, rules, &out)
	default:
		out.Code = "RESOURCE_ACTION_INVALID"
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.currentRun(request.RunIdentity) {
		out.Code, out.Items, out.Total = "RESOURCE_RUN_CHANGED", []ProviderResourceItem{}, 0
	}
	return out
}

// Provider I/O runs outside the engine lock so listing and cancellation can progress.
func applyProviderRequest[T P.Provider](request ProviderResourceRequest, providers map[string]T, out *ProviderResourceReceipt) {
	if request.Action == "list" {
		if request.Name != "" || request.Attempt != 0 || request.Challenge != "" || request.Remember ||
			request.Window.Offset < 0 || request.Window.Offset > len(providers) || request.Window.Limit < 0 || request.Window.Limit > MaxProviderRows {
			out.Code = "RESOURCE_ACTION_INVALID"
			return
		}
		names := make([]string, 0, len(providers))
		for name := range providers {
			names = append(names, name)
		}
		slices.Sort(names)
		limit := request.Window.Limit
		if limit == 0 {
			limit = MaxProviderRows
		}
		out.Total = len(names)
		end := len(names)
		if end-request.Window.Offset > limit {
			end = request.Window.Offset + limit
		}
		for _, name := range names[request.Window.Offset:end] {
			out.Items = append(out.Items, providerResourceItem(providers[name]))
		}
		return
	}
	if request.Name == "" || request.Window != (ProviderWindow{}) {
		out.Code = "RESOURCE_ACTION_INVALID"
		return
	}
	provider, found := providers[request.Name]
	if !found {
		out.Code = "RESOURCE_NOT_FOUND"
		return
	}
	managed, mutable := P.Provider(provider).(managedProvider)
	if !mutable {
		out.Items = append(out.Items, providerResourceItem(provider))
		out.Code = "RESOURCE_IMMUTABLE"
		return
	}
	var status resource.ManagedStatus
	switch {
	case request.Action == "update" && request.Attempt == 0 && request.Challenge == "" && !request.Remember:
		status, out.Code = managed.RefreshManaged("", false)
	case request.Action == "confirm" && request.Attempt == 0 && len(request.Challenge) == 64:
		status, out.Code = managed.RefreshManaged(request.Challenge, request.Remember)
	case request.Action == "abort" && request.Attempt == 0 && len(request.Challenge) == 64 && !request.Remember:
		status, out.Code = managed.AbortManaged(request.Challenge)
	case request.Action == "cancel" && request.Attempt > 0 && request.Challenge == "" && !request.Remember:
		status, out.Code = managed.CancelManaged(request.Attempt)
	default:
		out.Code = "RESOURCE_ACTION_INVALID"
		return
	}
	item := providerResourceItem(provider)
	item.ManagedStatus = status
	out.Items = append(out.Items, item)
}

func providerResourceItem(provider P.Provider) ProviderResourceItem {
	item := ProviderResourceItem{Name: provider.Name(), Vehicle: provider.VehicleType().String()}
	switch typed := provider.(type) {
	case P.ProxyProvider:
		item.ProxyProviderCounts = &ProxyProviderCounts{ProxyCount: typed.Count(), Version: typed.Version()}
	case P.RuleProvider:
		item.RuleProviderCounts = &RuleProviderCounts{RuleCount: typed.Count()}
	}
	if managed, ok := provider.(managedProvider); ok {
		item.ManagedStatus = managed.ManagedStatus()
	} else {
		item.State = "inline"
	}
	return item
}
