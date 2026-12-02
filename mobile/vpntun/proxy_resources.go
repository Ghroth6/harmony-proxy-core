//go:build with_gvisor

package vpntun

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"strings"
	"unicode"

	AP "github.com/metacubex/mihomo/adapter/provider"
	"github.com/metacubex/mihomo/config"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/metacubex/mihomo/mobile/profile"
)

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
				if !profile.BindReferencedFile(fileRoot, entry) {
					return nil, false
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
