package profile

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"sync"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/config"
	C "github.com/metacubex/mihomo/constant"
	_ "github.com/metacubex/mihomo/hub/executor" // links the fixed parser's temporary general update
	"github.com/metacubex/mihomo/mobile/georesource"
	"github.com/metacubex/mihomo/mobile/validation"
)

type Receipt struct {
	SchemaVersion int                     `json:"schemaVersion"`
	OperationID   string                  `json:"operationId"`
	State         string                  `json:"state"`
	Code          string                  `json:"code"`
	InputDigest   string                  `json:"inputDigest"`
	CoreIdentity  validation.CoreIdentity `json:"coreIdentity"`
	PackageGeo    []georesource.Kind      `json:"packageGeo,omitempty"`
}

var prepareMu sync.Mutex

// Prepare checks the actual parser without applying the resulting config.
// The process is dedicated to preparation, and the caller provides its own
// private writable root. Each successful admission gets a fresh directory.
func Prepare(operationID string, input []byte, preparationRoot string) Receipt {
	return PrepareScoped(operationID, input, preparationRoot, MaterialScope{})
}

func PrepareScoped(operationID string, input []byte, preparationRoot string, scope MaterialScope) (receipt Receipt) {
	digest := sha256.Sum256(input)
	receipt = Receipt{
		SchemaVersion: 1, OperationID: operationID,
		InputDigest: "sha256:" + hex.EncodeToString(digest[:]), CoreIdentity: validation.Identity(),
	}
	if len(operationID) == 0 || len(operationID) > validation.MaxOperationBytes || len(input) > validation.MaxInputBytes {
		receipt.State, receipt.Code = "failure", "PROFILE_REQUEST_INVALID"
		return receipt
	}
	if !claimProcess(preparationProcess) {
		receipt.State, receipt.Code = "deferred", "PROFILE_PROCESS_DEFERRED"
		return receipt
	}
	prepareMu.Lock()
	defer prepareMu.Unlock()
	defer func() {
		if recover() != nil {
			receipt.State, receipt.Code = "failure", "PROFILE_PARSER_FAILED"
		}
	}()
	if isEncrypted(input) {
		receipt.State, receipt.Code = "deferred", "PROFILE_RESOURCE_DEFERRED"
		return receipt
	}
	raw, err := DecodeRuntime(input)
	if err != nil {
		receipt.State, receipt.Code = "invalid", "PROFILE_FORMAT_INVALID"
		if errors.Is(err, ErrTransparentListener) {
			receipt.Code = "PROFILE_TRANSPARENT_LISTENER_UNSUPPORTED"
		}
		return receipt
	}
	if code := BindZeroTierPlanets(raw, scope); code != "" {
		receipt.State, receipt.Code = "deferred", code
		if code == "PROFILE_ZEROTIER_PLANET_INVALID" || code == "PROFILE_ZEROTIER_NETWORK_INVALID" {
			receipt.State = "invalid"
		}
		return receipt
	}
	if code := BindOutboundCredentials(raw, scope); code != "" {
		receipt.State, receipt.Code = "deferred", code
		return receipt
	}
	if code := ParseDeferral(raw); code != "" {
		receipt.State, receipt.Code = "deferred", code
		return receipt
	}
	if !filepath.IsAbs(preparationRoot) {
		receipt.State, receipt.Code = "deferred", "PROFILE_SCRATCH_UNAVAILABLE"
		return receipt
	}
	root := filepath.Clean(preparationRoot)
	if stat, err := os.Lstat(root); err != nil || !stat.IsDir() {
		receipt.State, receipt.Code = "deferred", "PROFILE_SCRATCH_UNAVAILABLE"
		return receipt
	}
	scratch, err := os.MkdirTemp(root, "clashoh-prepare-")
	if err != nil {
		receipt.State, receipt.Code = "deferred", "PROFILE_SCRATCH_UNAVAILABLE"
		return receipt
	}
	previousHome := C.Path.HomeDir()
	C.SetHomeDir(scratch)
	defer func() {
		C.SetHomeDir(previousHome)
		// The safe parse path produces no files. Refuse a ready result if
		// a future engine change creates an unexpected persistent artifact.
		if err := os.Remove(scratch); err != nil {
			receipt.State, receipt.Code = "failure", "PROFILE_CLEANUP_FAILED"
		}
	}()
	// The parser uses the same range, filters and upstream settings with an
	// in-memory pool. Only the runtime owner may open the shared cache.db.
	raw.Profile.StoreFakeIP = false
	admit := raw.MobileProviderAdmission
	raw.MobileProviderAdmission = func(proxy map[string]any) error {
		if err := admit(proxy); err != nil {
			return err
		}
		if preparationOutboundDeferral(proxy) != "" {
			return errProviderOutboundDeferred
		}
		return nil
	}
	packageGeo := planGeo(raw)
	parsed, err := config.ParseRawConfig(raw)
	if err != nil {
		receipt.State, receipt.Code = "invalid", "PROFILE_PARSE_INVALID"
		var unavailable *adapter.UnsupportedProxyTypeError
		if errors.As(err, &unavailable) {
			receipt.State, receipt.Code = "deferred", "PROFILE_ADAPTER_DEFERRED"
			if unavailable.InProvider {
				receipt.Code = "PROFILE_RESOURCE_DEFERRED"
			}
		}
		if errors.Is(err, errProviderOutboundDeferred) {
			receipt.State, receipt.Code = "deferred", "PROFILE_RESOURCE_DEFERRED"
		}
		if errors.Is(err, config.ErrProxyRelease) {
			receipt.State, receipt.Code = "failure", "PROFILE_CLEANUP_FAILED"
		}
		return receipt
	}
	if ReleaseParsed(parsed) != nil {
		receipt.State, receipt.Code = "failure", "PROFILE_CLEANUP_FAILED"
		return receipt
	}
	receipt.State = "ready"
	receipt.PackageGeo = packageGeo()
	return receipt
}

// ReleaseParsed releases a parsed candidate that has not been applied.
func ReleaseParsed(parsed *config.Config) error {
	return errors.Join(config.ReleaseProxyState(parsed.Proxies, parsed.Providers), config.ReleaseRuleProviders(parsed.RuleProviders))
}
