// Package ageinput exposes mobile age operations without process-wide identity.
package ageinput

import (
	"bytes"
	"strings"

	"github.com/metacubex/mihomo/component/age"
	"github.com/metacubex/mihomo/mobile/validation"
)

const KeyLimit = 16384

type OpenCode int32

const (
	Success OpenCode = iota
	InvalidArguments
	KeyRequired
	KeyInvalid
	AuthenticationFailed
)

type KeyReceipt struct {
	Code       string   `json:"code"`
	SecretKey  string   `json:"secretKey,omitempty"`
	PublicKeys []string `json:"publicKeys,omitempty"`
}

func Key(operation, value string) (receipt KeyReceipt) {
	if len(value) > KeyLimit || strings.ContainsRune(value, '\x00') {
		return KeyReceipt{Code: "AGE_KEY_INVALID"}
	}
	switch operation {
	case "generate-x25519", "generate-hybrid":
		if value != "" {
			return KeyReceipt{Code: "AGE_KEY_INVALID"}
		}
		var secret, recipient string
		var err error
		if operation == "generate-x25519" {
			secret, recipient, err = age.GenX25519KeyPair()
		} else {
			secret, recipient, err = age.GenHybridKeyPair()
		}
		if err != nil {
			return KeyReceipt{Code: "AGE_GENERATION_FAILED"}
		}
		return KeyReceipt{SecretKey: secret, PublicKeys: []string{recipient}}
	case "derive":
		recipients, err := age.ToPublicKeys(value)
		if err != nil || len(recipients) == 0 {
			return KeyReceipt{Code: "AGE_KEY_INVALID"}
		}
		return KeyReceipt{PublicKeys: recipients}
	case "validate-public":
		if strings.TrimSpace(value) != "" && age.VerityPublicKeys(value) == nil {
			return KeyReceipt{}
		}
	}
	return KeyReceipt{Code: "AGE_KEY_INVALID"}
}

// Open returns private effective bytes. Its output is used for checking and
// loading only. The source file remains owned by the application.
func Open(input []byte, identity string) ([]byte, OpenCode) {
	if len(input) == 0 || len(input) > validation.MaxInputBytes {
		return nil, InvalidArguments
	}
	if !bytes.HasPrefix(input, []byte(age.FileHeader)) {
		return input, Success
	}
	if strings.TrimSpace(identity) == "" {
		return nil, KeyRequired
	}
	if len(identity) > KeyLimit || strings.ContainsRune(identity, '\x00') || age.VeritySecretKeys(identity) != nil {
		return nil, KeyInvalid
	}
	output, err := age.DecryptBytesScoped(input, validation.MaxInputBytes, identity)
	if err != nil || len(output) == 0 || bytes.HasPrefix(output, []byte(age.FileHeader)) {
		return nil, AuthenticationFailed
	}
	return output, Success
}
