package age

import (
	"bytes"
	"errors"
	"io"

	cipher "github.com/metacubex/age"
	"github.com/metacubex/age/armor"
)

// DecryptBytesScoped opens an input with only the supplied keys and bounds its plaintext.
func DecryptBytesScoped(data []byte, limit int64, keys ...string) ([]byte, error) {
	if !bytes.HasPrefix(data, []byte(FileHeader)) {
		return data, nil
	}
	var identities []cipher.Identity
	for _, key := range keys {
		parsed, err := parseIdentities(key)
		if err != nil {
			return nil, err
		}
		identities = append(identities, parsed...)
	}
	reader, err := cipher.Decrypt(armor.NewReader(bytes.NewReader(data)), identities...)
	if err != nil {
		return nil, err
	}
	if limit < 0 {
		return io.ReadAll(reader)
	}
	plain, err := io.ReadAll(io.LimitReader(reader, limit+1))
	if int64(len(plain)) > limit {
		return nil, errors.New("decrypted content exceeds bound")
	}
	return plain, err
}
