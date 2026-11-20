//go:build with_gvisor

package vpntun_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"testing"

	"github.com/metacubex/mihomo/component/age"
	"github.com/metacubex/mihomo/mobile/ageinput"
	"github.com/metacubex/mihomo/mobile/profile"
	"github.com/metacubex/mihomo/mobile/protection"
	"github.com/metacubex/mihomo/mobile/vpntun"
)

type agePreparationFixture struct {
	Root   string
	Cipher []byte
	Key    string
}

func TestEncryptedProfilePreparationWorker(t *testing.T) {
	if os.Getenv("CLASHOH_TEST_AGE_PREPARATION_WORKER") != "1" {
		t.Skip("separate preparation process")
	}
	var fixture agePreparationFixture
	if err := json.NewDecoder(os.Stdin).Decode(&fixture); err != nil {
		t.Fatal("fixture unavailable")
	}
	input, code := ageinput.Open(fixture.Cipher, fixture.Key)
	if code != ageinput.Success {
		t.Fatalf("scoped open: %d", code)
	}
	if receipt := profile.Prepare("prepare-b-while-a-runs", input, fixture.Root); receipt.State != "ready" {
		t.Fatalf("preparation returned %s/%s", receipt.State, receipt.Code)
	}
}

func TestEncryptedProfileBCheckDoesNotChangeLiveA(t *testing.T) {
	home := vpnTestHome(t)
	if home == "" {
		return
	}
	a, aUDP := mixedPortFixture(t)
	defer aUDP.Close()
	b, bUDP := mixedPortFixture(t)
	defer bUDP.Close()
	output := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "forwarded by the current profile")
	}))
	defer output.Close()
	keyA := ageinput.Key("generate-x25519", "")
	keyB := ageinput.Key("generate-hybrid", "")
	if keyA.Code != "" || keyB.Code != "" {
		t.Fatal("generator failed")
	}
	raw := func(port int) []byte {
		return []byte(fmt.Sprintf("mode: rule\nport: %d\nrules: ['MATCH,DIRECT']\n", port))
	}
	cipherA, err := age.EncryptBytes(raw(a.Port), keyA.PublicKeys[0])
	if err != nil {
		t.Fatal("envelope A")
	}
	cipherB, err := age.EncryptBytes(raw(b.Port), keyB.PublicKeys[0])
	if err != nil {
		t.Fatal("envelope B")
	}
	opened, code := ageinput.Open(cipherA, keyA.SecretKey)
	if code != ageinput.Success {
		t.Fatalf("open A: %d", code)
	}
	publishTestNetwork(t, 1)
	var gate protection.Gate
	if gate.InstallDialerHook() != protection.Success {
		t.Fatal("install route hook")
	}
	engine := vpntun.NewEngine(&gate)
	t.Cleanup(func() { engine.Stop(1) })
	if state := engine.StartProxy(1, opened, vpntun.ProxyOptions{Home: home, NetworkGeneration: 1}); state.State != "running" {
		t.Fatalf("start A: %s/%s", state.State, state.Code)
	}
	queryProxy(t, "http", a, output.URL, "forwarded by the current profile")
	executable, err := os.Executable()
	if err != nil {
		t.Fatal("test runner unavailable")
	}
	encoded, err := json.Marshal(agePreparationFixture{Root: t.TempDir(), Cipher: cipherB, Key: keyB.SecretKey})
	if err != nil {
		t.Fatal("fixture encoding failed")
	}
	worker := exec.Command(executable, "-test.run=^TestEncryptedProfilePreparationWorker$")
	worker.Env = append(os.Environ(), "CLASHOH_TEST_AGE_PREPARATION_WORKER=1")
	worker.Stdin = bytes.NewReader(encoded)
	if err := worker.Start(); err != nil {
		t.Fatal("preparation worker failed to start")
	}
	queryProxy(t, "http", a, output.URL, "forwarded by the current profile")
	if wrong, code := ageinput.Open(cipherB, keyA.SecretKey); code != ageinput.AuthenticationFailed || wrong != nil {
		t.Fatal("A's identity opened B")
	}
	if err := worker.Wait(); err != nil {
		t.Fatal("B's correctly keyed full preparation failed")
	}
	if current := engine.Query(1); current.State != "running" {
		t.Fatalf("checking B changed live A: %s", current.State)
	}
	again, code := ageinput.Open(cipherA, keyA.SecretKey)
	if code != ageinput.Success || !bytes.Equal(again, opened) {
		t.Fatal("A's binding changed")
	}
	queryProxy(t, "http", a, output.URL, "forwarded by the current profile")
	openedB, code := ageinput.Open(cipherB, keyB.SecretKey)
	if code != ageinput.Success {
		t.Fatalf("open B: %d", code)
	}
	if result := engine.Reload(1, 1, openedB); !result.Applied {
		t.Fatalf("adopt B: %s/%s", result.State, result.Code)
	}
	queryProxy(t, "http", b, output.URL, "forwarded by the current profile")
	engine.Stop(1)
	if late := engine.Reload(1, 2, opened); late.Applied {
		t.Fatal("late checked bytes revived a stopped run")
	}
}
