// Package validation exposes the single read-only mobile validation operation.
// It uses the upstream format decoder only. Preparing an effective
// configuration also requires the client's settings and resource inputs.
package validation

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"strings"

	"github.com/metacubex/mihomo/config"
	"github.com/metacubex/mihomo/constant"
)

const (
	MaxInputBytes     = 1<<31 - 1 // signed C.int length at the native ABI
	MaxOperationBytes = 128
	ABIVersion        = 1
)

// SourceRevision is set by the build to the immutable source commit. Unstamped
// development builds identify themselves explicitly and cannot prove provenance.
var SourceRevision = "development-unidentified"

//go:embed upstream-revision.txt
var upstreamRevision string

type Diagnostic struct {
	Code    string `json:"code"`
	Field   string `json:"field"`
	Message string `json:"message"`
}

type CoreIdentity struct {
	Name             string `json:"name"`
	SourceRevision   string `json:"sourceRevision"`
	UpstreamRevision string `json:"upstreamRevision"`
	ABIVersion       int    `json:"abiVersion"`
}

type CoreBuildIdentity struct {
	CoreIdentity
	Version string `json:"version"`
}

type Receipt struct {
	SchemaVersion int          `json:"schemaVersion"`
	OperationID   string       `json:"operationId"`
	InputDigest   string       `json:"inputDigest"`
	Phase         string       `json:"phase"`
	Category      string       `json:"category"`
	Diagnostics   []Diagnostic `json:"diagnostics"`
	CoreIdentity  CoreIdentity `json:"coreIdentity"`
	Covered       []string     `json:"covered"`
	Uncovered     []string     `json:"uncovered"`
}

// Identity is the actual core build provenance shared by value-only mobile APIs.
func Identity() CoreIdentity {
	return CoreIdentity{Name: "Mihomo", SourceRevision: SourceRevision,
		UpstreamRevision: strings.TrimSpace(upstreamRevision), ABIVersion: ABIVersion}
}

// BuildIdentity reports the version exported by the loaded Mihomo library.
func BuildIdentity() CoreBuildIdentity {
	return CoreBuildIdentity{CoreIdentity: Identity(), Version: constant.Version}
}

func Validate(operationID string, input []byte) (receipt Receipt) {
	digest := sha256.Sum256(input)
	receipt = Receipt{
		SchemaVersion: 1, OperationID: operationID,
		InputDigest: "sha256:" + hex.EncodeToString(digest[:]),
		Phase:       "format", Category: "failure",
		Diagnostics: []Diagnostic{}, Covered: []string{},
		Uncovered:    []string{"semantic-validation"},
		CoreIdentity: Identity(),
	}
	defer func() {
		if recover() != nil {
			receipt.Category = "failure"
			receipt.Diagnostics = []Diagnostic{{Code: "CORE_FAILURE", Field: "", Message: "Core validation did not complete."}}
		}
	}()
	if len(operationID) == 0 || len(operationID) > MaxOperationBytes || len(input) > MaxInputBytes {
		receipt.Diagnostics = []Diagnostic{{Code: "REQUEST_BOUNDS", Field: "", Message: "Validation request exceeds the operation or input limit."}}
		return
	}
	if len(bytes.TrimSpace(input)) == 0 {
		receipt.Category = "invalid"
		receipt.Diagnostics = []Diagnostic{{Code: "CONFIG_EMPTY", Field: "", Message: "Configuration is empty."}}
		return
	}
	_, err := config.UnmarshalRawConfig(input)
	if err != nil {
		receipt.Category = "invalid"
		// Core errors can echo scalar values (including credentials). Preserve
		// the classification, never publish the unsanitized parser error.
		receipt.Diagnostics = []Diagnostic{{Code: "FORMAT_INVALID", Field: "", Message: "Mihomo could not decode the configuration format."}}
		return
	}
	receipt.Covered = []string{"mihomo-format"}
	receipt.Category = "incomplete"
	receipt.Diagnostics = []Diagnostic{{Code: "SEMANTICS_NOT_CHECKED", Message: "Format decoded. Full configuration validation uses the prepared-policy operation."}}
	return
}
