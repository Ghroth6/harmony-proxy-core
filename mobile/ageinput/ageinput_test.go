package ageinput_test

import (
	"bytes"
	"strings"
	"sync"
	"testing"

	"github.com/metacubex/mihomo/component/age"
	"github.com/metacubex/mihomo/mobile/ageinput"
)

func TestEachArmorRequiresItsOwnKeyUnderConcurrentChecks(t *testing.T) {
	type sample struct {
		generator string
		plaintext []byte
		cipher    []byte
		key       string
	}
	inputs := []sample{
		{generator: "generate-x25519", plaintext: []byte("mode: rule\nrules: ['MATCH,DIRECT']\n")},
		{generator: "generate-hybrid", plaintext: []byte("mode: global\nrules: ['MATCH,REJECT']\n")},
	}
	for index := range inputs {
		input := &inputs[index]
		generated := ageinput.Key(input.generator, "")
		if generated.Code != "" || generated.SecretKey == "" || len(generated.PublicKeys) != 1 {
			t.Fatal("key generation did not provide one private/public pair")
		}
		input.key = generated.SecretKey
		derived := ageinput.Key("derive", input.key)
		if derived.Code != "" || len(derived.PublicKeys) != 1 || derived.PublicKeys[0] != generated.PublicKeys[0] ||
			ageinput.Key("validate-public", derived.PublicKeys[0]).Code != "" {
			t.Fatal("the generated identity and recipient do not correspond")
		}
		var err error
		input.cipher, err = age.EncryptBytes(input.plaintext, generated.PublicKeys[0])
		if err != nil {
			t.Fatal(err)
		}
	}
	// Even a matching legacy process key is excluded from the scoped mobile call.
	age.SetGlobalSecretKeys(inputs[0].key)
	defer age.SetGlobalSecretKeys()
	var group sync.WaitGroup
	for index := range inputs {
		input, other := inputs[index], inputs[1-index]
		group.Add(1)
		go func() {
			defer group.Done()
			before := bytes.Clone(input.cipher)
			if plaintext, code := ageinput.Open(input.cipher, other.key); code != ageinput.AuthenticationFailed || plaintext != nil {
				t.Error("an unrelated identity opened the armor")
			}
			if plaintext, code := ageinput.Open(input.cipher, ""); code != ageinput.KeyRequired || plaintext != nil {
				t.Error("a missing scoped identity opened the armor")
			}
			if plaintext, code := ageinput.Open(input.cipher, input.key); code != ageinput.Success || !bytes.Equal(plaintext, input.plaintext) {
				t.Error("the matching instance did not open the expected YAML")
			}
			if !bytes.Equal(input.cipher, before) || !strings.HasPrefix(string(before), age.FileHeader) {
				t.Error("opening modified the original armor")
			}
		}()
	}
	group.Wait()
}
