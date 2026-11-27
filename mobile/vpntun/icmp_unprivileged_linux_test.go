//go:build linux && with_gvisor

package vpntun_test

import (
	"errors"
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

func TestVPNICMPUnprivilegedDatagramUsesTheKernelEcho(t *testing.T) {
	raw, err := unix.Socket(unix.AF_INET, unix.SOCK_RAW, unix.IPPROTO_ICMP)
	if err == nil {
		unix.Close(raw)
		t.Skip("requires an unprivileged process without raw ICMP")
	}
	if !errors.Is(err, os.ErrPermission) {
		t.Fatalf("raw ICMP socket: %v", err)
	}
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, unix.IPPROTO_ICMP)
	if err != nil {
		t.Skipf("host does not admit ordinary ICMP datagram sockets: %v", err)
	}
	unix.Close(fd)
	// sing-tun first checks connectivity and then opens an independent socket
	// to map the request identifier. Both sockets must pass protection.
	verifyKernelEcho(t, hostPrivateIPv4(t), 2)
}
