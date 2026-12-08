//go:build with_gvisor

package vpntun

import (
	"fmt"
	"os"
	"os/exec"
	"testing"
	"time"
)

func FixtureNetworkBytes(generation uint64) []byte {
	return []byte(fmt.Sprintf(`{"schemaVersion":1,"generation":%d,"networkId":73,"vpn":false,"online":true,"dns":[],"interfaces":[{"name":"fixture","mtu":1500,"up":true,"addresses":["127.0.0.1/8"],"routes":[]}]}`, generation))
}

func FixtureHome(t *testing.T, deadline ...time.Duration) string {
	t.Helper()
	const fixtureHome = "CLASHOH_VPN_TEST_HOME"
	if home := os.Getenv(fixtureHome); home != "" {
		return home
	}
	timeout := 15 * time.Second
	if len(deadline) != 0 {
		timeout = deadline[0]
	}
	child := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$", "-test.timeout="+timeout.String(), "-test.v")
	child.Env = append(os.Environ(), fixtureHome+"="+t.TempDir())
	output, err := child.CombinedOutput()
	if err != nil {
		t.Fatalf("VPN process test failed: %v\n%s", err, output)
	}
	t.Logf("%s", output)
	return ""
}
