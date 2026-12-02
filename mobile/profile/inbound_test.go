package profile_test

import (
	"fmt"
	"net"
	"testing"

	"github.com/metacubex/mihomo/mobile/profile"
)

func TestPrepareKeepsNamedListenersWithoutOpeningTheirPorts(t *testing.T) {
	occupied, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	input := []byte(fmt.Sprintf(`
listeners:
  - { name: http-required, type: http, listen: 127.0.0.1, port: %d }
  - { name: filtered-tun, type: tun, listen: invalid }
  - { name: filtered-redir, type: redir, listen: invalid }
  - { name: filtered-tproxy, type: tproxy, listen: invalid }
rules: ['MATCH,DIRECT']
`, occupied.Addr().(*net.TCPAddr).Port))
	root := t.TempDir()
	receipt := profile.Prepare("named-http", input, root)
	if receipt.State != "ready" || receipt.Code != "" {
		t.Fatalf("named profile did not reach real semantic preparation: %+v", receipt)
	}
	decoded, err := profile.DecodeRuntime(input)
	if err != nil || len(decoded.Listeners) != 1 || decoded.Listeners[0]["name"] != "http-required" {
		t.Fatalf("runtime did not retain the same required entry: %+v, %v", decoded, err)
	}
	for _, field := range []string{"redir-port", "tproxy-port", "iptables"} {
		t.Run(field, func(t *testing.T) {
			setting := field + ": 4321\n"
			if field == "iptables" {
				setting = "iptables: {enable: true}\n"
			}
			result := profile.Prepare(field, append(append([]byte(nil), input...), []byte(setting)...), root)
			if result.State != "invalid" || result.Code != "PROFILE_TRANSPARENT_LISTENER_UNSUPPORTED" {
				t.Fatalf("top-level transparent request was not reported: %+v", result)
			}
		})
	}
}
