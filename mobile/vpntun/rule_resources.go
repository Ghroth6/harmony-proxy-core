//go:build with_gvisor

package vpntun

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"strings"

	"github.com/metacubex/mihomo/config"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/metacubex/mihomo/mobile/profile"
	RP "github.com/metacubex/mihomo/rules/provider"
)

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
