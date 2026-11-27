// Package network submits a complete non-VPN underlying platform observation.
package network

import (
	"bytes"
	"encoding/json"
	"errors"
	"regexp"
	"sync"

	"github.com/metacubex/mihomo/component/platformnetwork"
	"github.com/metacubex/mihomo/component/resolver"
	_ "github.com/metacubex/mihomo/dns"
	"github.com/metacubex/mihomo/mobile/internal/jsonvalue"
	"github.com/metacubex/mihomo/mobile/profile"
	"github.com/metacubex/mihomo/mobile/validation"
)

const ContractVersion = 1
const MaxInputBytes = validation.MaxInputBytes // signed C.int at the native ABI
const MaxSafeInteger = 9007199254740991

type Receipt struct {
	SchemaVersion int                     `json:"schemaVersion"`
	OperationID   string                  `json:"operationId"`
	Generation    uint64                  `json:"generation"`
	Category      string                  `json:"category"`
	Code          string                  `json:"code"`
	CoreIdentity  validation.CoreIdentity `json:"coreIdentity"`
}

// The initial observation identifies the run throughout its later network changes.
type Lease struct{ initialGeneration uint64 }

var path struct {
	sync.Mutex
	owner *Lease
}
var operationPattern = regexp.MustCompile(`^[A-Za-z0-9:_-]{1,128}$`)

type submitted struct {
	SchemaVersion int  `json:"schemaVersion"`
	VPN           bool `json:"vpn"`
	platformnetwork.Snapshot
	OwnerGeneration uint64 `json:"ownerGeneration,omitempty"`
}

func fields(value json.RawMessage, required []string, optional ...string) bool {
	var object map[string]json.RawMessage
	if json.Unmarshal(value, &object) != nil || object == nil {
		return false
	}
	allowed := make(map[string]bool)
	for _, key := range required {
		if _, exists := object[key]; !exists {
			return false
		}
		allowed[key] = true
	}
	for _, key := range optional {
		allowed[key] = true
	}
	for key := range object {
		if !allowed[key] {
			return false
		}
	}
	return true
}
func decode(input []byte) (submitted, error) {
	invalid := errors.New("NETWORK_SNAPSHOT_INVALID")
	if len(input) == 0 || len(input) > MaxInputBytes || jsonvalue.Validate(input) != nil || !fields(input, []string{"schemaVersion", "generation", "networkId", "vpn", "online", "dns", "interfaces"}, "ownerGeneration") {
		return submitted{}, invalid
	}
	var original map[string]json.RawMessage
	_ = json.Unmarshal(input, &original)
	if raw, exists := original["ownerGeneration"]; exists {
		var owner uint64
		if json.Unmarshal(raw, &owner) != nil || owner == 0 || owner > MaxSafeInteger {
			return submitted{}, invalid
		}
	}
	var interfaces []json.RawMessage
	if json.Unmarshal(original["interfaces"], &interfaces) != nil {
		return submitted{}, invalid
	}
	for _, raw := range interfaces {
		if !fields(raw, []string{"name", "mtu", "up", "addresses", "routes"}, "index") {
			return submitted{}, invalid
		}
		var iface map[string]json.RawMessage
		_ = json.Unmarshal(raw, &iface)
		var routes []json.RawMessage
		if json.Unmarshal(iface["routes"], &routes) != nil {
			return submitted{}, invalid
		}
		for _, route := range routes {
			if !fields(route, []string{"destination"}, "gateway") {
				return submitted{}, invalid
			}
		}
	}
	var value submitted
	decoder := json.NewDecoder(bytes.NewReader(input))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&value) != nil || value.SchemaVersion != 1 || value.VPN || value.Generation == 0 || value.Generation > MaxSafeInteger || value.NetworkID < 0 || value.NetworkID > MaxSafeInteger {
		return submitted{}, invalid
	}
	for _, iface := range value.Interfaces {
		if iface.Index > 0x7fffffff || iface.MTU > 65535 {
			return submitted{}, invalid
		}
	}
	validated, err := platformnetwork.Validate(value.Snapshot)
	if err != nil {
		return submitted{}, invalid
	}
	value.Snapshot = validated
	return value, nil
}

func Submit(operationID string, input []byte) Receipt {
	r := Receipt{SchemaVersion: 1, OperationID: operationID, Generation: requestedGeneration(input),
		Category: "invalid", Code: "NETWORK_SNAPSHOT_INVALID", CoreIdentity: validation.Identity()}
	if !operationPattern.MatchString(operationID) {
		r.Code = "NETWORK_OPERATION_INVALID"
		return r
	}
	next, err := decode(input)
	if err != nil {
		return r
	}
	r.Generation = next.Generation
	path.Lock()
	defer path.Unlock()
	if next.OwnerGeneration != 0 && (path.owner == nil || path.owner.initialGeneration != next.OwnerGeneration) {
		r.Category, r.Code = "stale", "NETWORK_OWNER_RETIRED"
		return r
	}
	if path.owner != nil && next.OwnerGeneration == 0 {
		r.Category = "busy"
		r.Code = "NETWORK_RUNTIME_BUSY"
		return r
	}
	previous, _ := platformnetwork.Generation()
	if next.Generation <= previous {
		r.Category = "stale"
		r.Code = "NETWORK_GENERATION_STALE"
		return r
	}
	if !profile.EnterRuntime() {
		r.Category = "failure"
		r.Code = "NETWORK_PROCESS_ROLE"
		return r
	}
	if err = platformnetwork.Publish(next.Snapshot); err != nil {
		r.Category = "failure"
		r.Code = "NETWORK_PUBLISH_FAILED"
		return r
	}
	// Resolver caches and in-flight queries are keyed to their snapshot. Clear
	// the system resolver now so an idle transition also drops old entries.
	resolver.SystemResolver.ResetConnection()
	resolver.SystemResolver.ClearCache()
	r.Category = "published"
	r.Code = ""
	return r
}

func requestedGeneration(input []byte) uint64 {
	var request struct {
		Generation uint64 `json:"generation"`
	}
	if len(input) <= MaxInputBytes && json.Unmarshal(input, &request) == nil && request.Generation <= MaxSafeInteger {
		return request.Generation
	}
	return 0
}

// Acquire reserves the initial observation. Only updates for this owner can
// replace the network while it is in use.
func Acquire(generation uint64) (*Lease, string) {
	path.Lock()
	defer path.Unlock()
	current, enabled := platformnetwork.Current()
	if generation == 0 || !enabled || current.Generation != generation {
		return nil, "NETWORK_GENERATION_MISMATCH"
	}
	if !current.Online {
		return nil, "NETWORK_OFFLINE"
	}
	if path.owner != nil {
		return nil, "NETWORK_RUNTIME_BUSY"
	}
	lease := &Lease{initialGeneration: generation}
	path.owner = lease
	return lease, ""
}

func (l *Lease) Release() {
	path.Lock()
	defer path.Unlock()
	if path.owner == l {
		path.owner = nil
	}
}
