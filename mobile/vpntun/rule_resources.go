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

	"github.com/metacubex/mihomo/component/resource"
	"github.com/metacubex/mihomo/config"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/metacubex/mihomo/mobile/profile"
	RP "github.com/metacubex/mihomo/rules/provider"
)

type RuleResourceRequest struct {
	Generation      uint64 `json:"generation"`
	ProfileRevision uint64 `json:"profileRevision"`
	ConfigurationID string `json:"configurationId"`
	Action          string `json:"action"`
	Name            string `json:"name"`
	Attempt         uint64 `json:"attempt"`
	Challenge       string `json:"challenge"`
	Remember        bool   `json:"remember"`
	Cursor          int    `json:"cursor"`
}

type RuleResourceReceipt struct {
	Generation      uint64             `json:"generation"`
	ProfileRevision uint64             `json:"profileRevision"`
	Code            string             `json:"code"`
	Items           []RuleResourceItem `json:"items"`
	NextCursor      int                `json:"nextCursor,omitempty"`
}

type RuleResourceItem struct {
	Name      string `json:"name"`
	Vehicle   string `json:"vehicle"`
	RuleCount int    `json:"ruleCount"`
	resource.ManagedStatus
}

type runRuleResources struct {
	generation uint64
	cancel     context.CancelFunc
	providers  map[string]P.RuleProvider
}

type ruleResourceLocation struct {
	cachePath string
	fileRoot  string
}

func planRuleResources(home, configurationID string, raw *config.RawConfig) (map[string]ruleResourceLocation, bool) {
	if len(raw.RuleProvider) == 0 {
		return nil, true
	}
	if configurationID == "" || len(configurationID) > 256 {
		return nil, false
	}
	canonicalHome, err := filepath.EvalSymlinks(home)
	if err != nil {
		return nil, false
	}
	fileRoot := profile.ReferencedFileRoot(canonicalHome, configurationID)
	locations := make(map[string]ruleResourceLocation, len(raw.RuleProvider))
	for name, entry := range raw.RuleProvider {
		for key, value := range entry {
			if !strings.EqualFold(key, "type") || value != "http" && value != "file" {
				continue
			}
			// Source identity uses the original declaration, before binding its
			// local path to this configuration's saved files.
			identity, err := json.Marshal([]any{configurationID, name, entry})
			if err != nil {
				return nil, false
			}
			if value == "file" && !profile.BindReferencedFile(fileRoot, entry) {
				return nil, false
			}
			digest := sha256.Sum256(identity)
			cache := filepath.Join(canonicalHome, "rule-providers", hex.EncodeToString(digest[:]), "resource")
			locations[name] = ruleResourceLocation{cachePath: cache, fileRoot: fileRoot}
			break
		}
	}
	return locations, true
}

func (e *Engine) installRuleResources(generation uint64, locations map[string]ruleResourceLocation, parsed *config.Config) {
	if len(parsed.RuleProviders) == 0 {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	e.ruleResources.Store(&runRuleResources{generation: generation, cancel: cancel, providers: parsed.RuleProviders})
	if e.startup.Load().state.Load() == startCancelled {
		cancel()
	}
	for name, provider := range parsed.RuleProviders {
		if rules, ok := provider.(*RP.RuleSetProvider); ok {
			location := locations[name]
			rules.EnableManagedWithPolicy(ctx, location.cachePath, location.fileRoot, location.cachePath+".policy")
		}
	}
}

func (e *Engine) releaseRuleResources() error {
	owned := e.ruleResources.Swap(nil)
	if owned == nil {
		return nil
	}
	owned.cancel()
	return config.ReleaseRuleProviders(owned.providers)
}

// RuleResources works against the running graph. Reads and cancellation can
// proceed while a provider is downloading or parsing a candidate.
func (e *Engine) RuleResources(request RuleResourceRequest) RuleResourceReceipt {
	out := RuleResourceReceipt{Generation: request.Generation, ProfileRevision: request.ProfileRevision, Items: []RuleResourceItem{}}
	e.mu.Lock()
	if !e.ruleResourcesCurrent(request) {
		e.mu.Unlock()
		out.Code = "RESOURCE_RUN_CHANGED"
		return out
	}
	providers := e.nodeGraph.config.RuleProviders
	e.mu.Unlock()
	if request.Action == "list" && request.Name == "" && request.Attempt == 0 && request.Challenge == "" && !request.Remember {
		out.Items, out.NextCursor, out.Code = listRuleResources(providers, request.Cursor)
	} else if request.Name != "" && request.Cursor == 0 {
		out.Items, out.Code = changeRuleResource(request, providers[request.Name])
	} else {
		out.Code = "RESOURCE_ACTION_INVALID"
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.ruleResourcesCurrent(request) {
		out.Code, out.Items, out.NextCursor = "RESOURCE_RUN_CHANGED", []RuleResourceItem{}, 0
	}
	return out
}

const ruleResourcePageSize = 64

func listRuleResources(providers map[string]P.RuleProvider, cursor int) ([]RuleResourceItem, int, string) {
	items := []RuleResourceItem{}
	if cursor < 0 || cursor > len(providers) {
		return items, 0, "RESOURCE_ACTION_INVALID"
	}
	names := make([]string, 0, len(providers))
	for name := range providers {
		names = append(names, name)
	}
	slices.Sort(names)
	end := len(names)
	if end-cursor > ruleResourcePageSize {
		end = cursor + ruleResourcePageSize
	}
	for _, name := range names[cursor:end] {
		items = append(items, ruleResourceItem(providers[name]))
	}
	if end < len(names) {
		return items, end, ""
	}
	return items, 0, ""
}

func (e *Engine) ruleResourcesCurrent(request RuleResourceRequest) bool {
	activation := e.startup.Load()
	return request.Generation != 0 && request.Generation == e.last.Generation && request.ProfileRevision == e.profileRevision &&
		request.ConfigurationID != "" && e.nodeGraph != nil && request.ConfigurationID == e.nodeGraph.configurationID &&
		e.last.State == "running" && activation != nil && activation.state.Load() == startCommitted &&
		(e.transport == nil || e.transport.Err() == nil)
}

func changeRuleResource(request RuleResourceRequest, provider P.RuleProvider) ([]RuleResourceItem, string) {
	if provider == nil {
		return []RuleResourceItem{}, "RESOURCE_NOT_FOUND"
	}
	rules, ok := provider.(*RP.RuleSetProvider)
	if !ok {
		return []RuleResourceItem{ruleResourceItem(provider)}, "RESOURCE_IMMUTABLE"
	}
	var status resource.ManagedStatus
	var code string
	switch {
	case request.Action == "update" && request.Attempt == 0 && request.Challenge == "" && !request.Remember:
		status, code = rules.RefreshManaged("", false)
	case request.Action == "confirm" && request.Attempt == 0 && len(request.Challenge) == 64:
		status, code = rules.RefreshManaged(request.Challenge, request.Remember)
	case request.Action == "abort" && request.Attempt == 0 && len(request.Challenge) == 64 && !request.Remember:
		status, code = rules.AbortManaged(request.Challenge)
	case request.Action == "cancel" && request.Attempt > 0 && request.Challenge == "" && !request.Remember:
		status, code = rules.CancelManaged(request.Attempt)
	default:
		return []RuleResourceItem{}, "RESOURCE_ACTION_INVALID"
	}
	item := RuleResourceItem{Name: rules.Name(), Vehicle: rules.VehicleType().String(), RuleCount: rules.Count(), ManagedStatus: status}
	return []RuleResourceItem{item}, code
}

func ruleResourceItem(provider P.RuleProvider) RuleResourceItem {
	item := RuleResourceItem{Name: provider.Name(), Vehicle: provider.VehicleType().String(), RuleCount: provider.Count()}
	if rules, ok := provider.(*RP.RuleSetProvider); ok {
		item.ManagedStatus = rules.ManagedStatus()
	} else {
		item.State = "inline"
	}
	return item
}
