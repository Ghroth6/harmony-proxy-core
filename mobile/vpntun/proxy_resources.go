//go:build with_gvisor

package vpntun

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"unicode"

	AP "github.com/metacubex/mihomo/adapter/provider"
	"github.com/metacubex/mihomo/component/resource"
	"github.com/metacubex/mihomo/config"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/metacubex/mihomo/mobile/profile"
)

type ProxyResourceRequest = RuleResourceRequest

type ProxyResourceItem struct {
	Name       string `json:"name"`
	Vehicle    string `json:"vehicle"`
	ProxyCount int    `json:"proxyCount"`
	Version    uint32 `json:"version"`
	resource.ManagedStatus
}

type ProxyResourceReceipt struct {
	Generation      uint64              `json:"generation"`
	ProfileRevision uint64              `json:"profileRevision"`
	Code            string              `json:"code"`
	Items           []ProxyResourceItem `json:"items"`
	NextCursor      int                 `json:"nextCursor,omitempty"`
}

type proxyResourceLocation struct {
	cachePath  string
	policyPath string
	fileRoot   string
}

type runProxyResources struct {
	generation uint64
	cancel     context.CancelFunc
	providers  map[string]P.ProxyProvider
}

// Capture the declared source before binding a file path to the selected
// configuration's private tree. A source change gets an independent cache.
func planProxyResources(home, configurationID string, raw *config.RawConfig) (map[string]proxyResourceLocation, bool) {
	if len(raw.ProxyProvider) == 0 {
		return nil, true
	}
	if configurationID == "" || len(configurationID) > 256 || strings.ContainsFunc(configurationID, unicode.IsControl) {
		return nil, false
	}
	canonicalHome, err := filepath.EvalSymlinks(home)
	if err != nil {
		return nil, false
	}
	fileRoot := profile.ReferencedFileRoot(canonicalHome, configurationID)
	locations := make(map[string]proxyResourceLocation, len(raw.ProxyProvider))
	for name, entry := range raw.ProxyProvider {
		source, err := json.Marshal([]any{configurationID, name, entry})
		if err != nil {
			return nil, false
		}
		digest := sha256.Sum256(source)
		directory := filepath.Join(canonicalHome, "proxy-providers", hex.EncodeToString(digest[:]))
		location := proxyResourceLocation{fileRoot: fileRoot, policyPath: filepath.Join(directory, "policy")}
		for key, field := range entry {
			if strings.EqualFold(key, "type") && (field == "http" || field == "file") {
				location.cachePath = filepath.Join(directory, "resource")
			}
			if strings.EqualFold(key, "type") && field == "file" {
				for pathKey, pathValue := range entry {
					if strings.EqualFold(pathKey, "path") {
						path, ok := pathValue.(string)
						if !ok || !filepath.IsLocal(path) || filepath.Clean(path) == "." {
							return nil, false
						}
						entry[pathKey] = filepath.Join(fileRoot, path)
					}
				}
			}
		}
		locations[name] = location
	}
	return locations, true
}

func (e *Engine) installProxyResources(generation uint64, locations map[string]proxyResourceLocation, parsed *config.Config) {
	if len(locations) == 0 {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	run := &runProxyResources{generation: generation, cancel: cancel, providers: make(map[string]P.ProxyProvider, len(locations))}
	for name, location := range locations {
		provider := parsed.Providers[name]
		if provider == nil {
			continue
		}
		run.providers[name] = provider
		if set, ok := provider.(*AP.ProxySetProvider); ok {
			set.EnableManagedWithPolicy(ctx, location.cachePath, location.fileRoot, location.policyPath)
		}
	}
	e.proxyResources.Store(run)
	if e.startup.Load().state.Load() == startCancelled {
		cancel()
	}
}

func (e *Engine) cancelProxyResources() {
	if previous := e.proxyResources.Swap(nil); previous != nil {
		previous.cancel()
	}
}

func (e *Engine) ProxyResources(request ProxyResourceRequest) ProxyResourceReceipt {
	out := ProxyResourceReceipt{Generation: request.Generation, ProfileRevision: request.ProfileRevision, Items: []ProxyResourceItem{}}
	e.mu.Lock()
	if !e.ruleResourcesCurrent(request) {
		e.mu.Unlock()
		out.Code = "RESOURCE_RUN_CHANGED"
		return out
	}
	var providers map[string]P.ProxyProvider
	if owner := e.proxyResources.Load(); owner != nil {
		providers = owner.providers
	}
	e.mu.Unlock()
	if request.Action == "list" && request.Name == "" && request.Attempt == 0 && request.Challenge == "" && !request.Remember {
		out.Items, out.NextCursor, out.Code = listProxyResources(providers, request.Cursor)
	} else if request.Name != "" && request.Cursor == 0 {
		out.Items, out.Code = changeProxyResource(request, providers[request.Name])
	} else {
		out.Code = "RESOURCE_ACTION_INVALID"
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.ruleResourcesCurrent(request) {
		out.Code, out.Items, out.NextCursor = "RESOURCE_RUN_CHANGED", []ProxyResourceItem{}, 0
	}
	return out
}

func listProxyResources(providers map[string]P.ProxyProvider, cursor int) ([]ProxyResourceItem, int, string) {
	items := []ProxyResourceItem{}
	if cursor < 0 || cursor > len(providers) {
		return items, 0, "RESOURCE_ACTION_INVALID"
	}
	names := make([]string, 0, len(providers))
	for name := range providers {
		names = append(names, name)
	}
	slices.Sort(names)
	end := len(names)
	if end-cursor > 64 {
		end = cursor + 64
	}
	for _, name := range names[cursor:end] {
		items = append(items, proxyResourceItem(providers[name]))
	}
	if end < len(names) {
		return items, end, ""
	}
	return items, 0, ""
}

func changeProxyResource(request ProxyResourceRequest, candidate P.ProxyProvider) ([]ProxyResourceItem, string) {
	if candidate == nil {
		return []ProxyResourceItem{}, "RESOURCE_NOT_FOUND"
	}
	provider, ok := candidate.(*AP.ProxySetProvider)
	if !ok {
		return []ProxyResourceItem{proxyResourceItem(candidate)}, "RESOURCE_IMMUTABLE"
	}
	var status resource.ManagedStatus
	var code string
	switch {
	case request.Action == "update" && request.Attempt == 0 && request.Challenge == "" && !request.Remember:
		status, code = provider.RefreshManaged("", false)
	case request.Action == "confirm" && request.Attempt == 0 && len(request.Challenge) == 64:
		status, code = provider.RefreshManaged(request.Challenge, request.Remember)
	case request.Action == "abort" && request.Attempt == 0 && len(request.Challenge) == 64 && !request.Remember:
		status, code = provider.AbortManaged(request.Challenge)
	case request.Action == "cancel" && request.Attempt > 0 && request.Challenge == "" && !request.Remember:
		status, code = provider.CancelManaged(request.Attempt)
	default:
		return []ProxyResourceItem{}, "RESOURCE_ACTION_INVALID"
	}
	item := proxyResourceItem(provider)
	item.ManagedStatus = status
	return []ProxyResourceItem{item}, code
}

func proxyResourceItem(provider P.ProxyProvider) ProxyResourceItem {
	item := ProxyResourceItem{Name: provider.Name(), Vehicle: provider.VehicleType().String(),
		ProxyCount: provider.Count(), Version: provider.Version()}
	if set, ok := provider.(*AP.ProxySetProvider); ok {
		item.ManagedStatus = set.ManagedStatus()
	} else {
		item.State = "inline"
	}
	return item
}
