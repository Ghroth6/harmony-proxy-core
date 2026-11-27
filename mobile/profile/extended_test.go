package profile_test

import (
	"testing"

	"github.com/metacubex/mihomo/mobile/profile"
)

func TestExtendedTransportPreparationUsesOwnedConstructors(t *testing.T) {
	home := t.TempDir()
	cases := []struct {
		name  string
		proxy string
	}{
		{"hysteria-udp", "type: hysteria, protocol: udp, up: 10 Mbps, down: 10 Mbps, auth-str: fixture"},
		{"hysteria2", "type: hysteria2, password: fixture"},
		{"tuic-v5", "type: tuic, uuid: aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa, password: fixture"},
		{"shadowquic", "type: shadowquic, username: fixture, password: fixture"},
		{"anytls", "type: anytls, password: fixture"},
		{"mieru", "type: mieru, transport: TCP, username: fixture, password: fixture"},
		{"sudoku", "type: sudoku, key: 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"},
		{"trusttunnel", "type: trusttunnel, username: fixture, password: fixture"},
		{"wireguard", "type: wireguard, ip: 198.18.117.10, private-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE=, public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAI="},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			input := []byte("proxies: [{name: candidate, server: 127.0.0.1, port: 1, " + tc.proxy + "}]\nrules: ['MATCH,candidate']\n")
			receipt := profile.Prepare(tc.name, input, home)
			if receipt.State != "ready" || receipt.Code != "" {
				t.Fatalf("fixed constructor did not prepare: %+v", receipt)
			}
		})
	}
}

func TestFakeTCPRestrictionFollowsEffectiveHysteriaTransport(t *testing.T) {
	home := t.TempDir()
	for _, tc := range []struct{ options, code string }{
		{"protocol: faketcp", "PROFILE_HYSTERIA_FAKE_TCP_UNAVAILABLE"},
		{"protocol: udp, obfs-protocol: faketcp", "PROFILE_HYSTERIA_FAKE_TCP_UNAVAILABLE"},
		{"protocol: faketcp, obfs-protocol: udp", ""},
		{"protocol: udp, certificate: certificate.pem", "PROFILE_ADAPTER_DEFERRED"},
	} {
		t.Run(tc.options, func(t *testing.T) {
			input := []byte("proxies: [{name: candidate, type: hysteria, server: 127.0.0.1, port: 1, up: 10 Mbps, down: 10 Mbps, " + tc.options + "}]\nrules: ['MATCH,candidate']\n")
			if receipt := profile.Prepare("effective-transport", input, home); receipt.Code != tc.code {
				t.Fatalf("got %s (%s), want %s", receipt.Code, receipt.State, tc.code)
			}
		})
	}
}
