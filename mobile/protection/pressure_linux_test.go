package protection_test

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/dialer"
	"github.com/metacubex/mihomo/mobile/protection"
)

func TestPhysicalDialUnderDescriptorPressure(t *testing.T) {
	// The process owns both its RLIMIT_NOFILE and the installed dialer hook.
	if mode := os.Getenv("CLASHOH_TEST_PRESSURE_MODE"); mode == "" {
		for _, mode := range []string{"vpn", "proxy"} {
			t.Run(mode, func(t *testing.T) {
				child := exec.Command(os.Args[0], "-test.run=^TestPhysicalDialUnderDescriptorPressure$", "-test.v")
				child.Env = append(os.Environ(), "CLASHOH_TEST_PRESSURE_MODE="+mode)
				if out, err := child.CombinedOutput(); err != nil {
					t.Fatalf("%s: %v\n%s", mode, err, out)
				}
			})
		}
		return
	}
	var limit syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &limit); err != nil {
		t.Fatal(err)
	}
	limit.Cur = 64
	if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &limit); err != nil {
		t.Fatal(err)
	}
	var g protection.Gate
	if status := g.InstallDialerHook(); status != protection.Success {
		t.Fatalf("install hook: %d", status)
	}
	var calls atomic.Int32
	if os.Getenv("CLASHOH_TEST_PRESSURE_MODE") == "vpn" {
		if status := g.Register(1, func(_, _ uint64, _ uintptr) int32 { calls.Add(1); return protection.Success }); status != protection.Success {
			t.Fatalf("register: %d", status)
		}
	} else if status := g.BeginProxy(1); status != protection.Success {
		t.Fatalf("start proxy: %d", status)
	}
	defer g.Unregister(1)
	target, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	dial := func() (net.Conn, error) {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		return dialer.DialContext(ctx, "tcp4", target.Addr().String())
	}
	connect := func() (net.Conn, *net.TCPConn) {
		t.Helper()
		conn, err := dial()
		if err != nil {
			t.Fatal(err)
		}
		if err = target.SetDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		peer, err := target.AcceptTCP()
		if err != nil {
			conn.Close()
			t.Fatal(err)
		}
		return conn, peer
	}
	exchange := func(conn, peer net.Conn, message string) {
		t.Helper()
		if err := conn.SetDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		if err := peer.SetDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(conn, message); err != nil {
			t.Fatal(err)
		}
		data := make([]byte, len(message))
		if _, err := io.ReadFull(peer, data); err != nil || string(data) != message {
			t.Fatalf("peer read %q: %v", data, err)
		}
	}
	established, peer := connect()
	defer established.Close()
	defer peer.Close()
	exchange(established, peer, "before")
	var files []*os.File
	for {
		f, err := os.Open(os.DevNull)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, f)
		if f.Fd() >= 48 {
			break
		}
	}
	before := calls.Load()
	rejected, err := dial()
	if rejected != nil {
		rejected.Close()
	}
	if !errors.Is(err, syscall.EMFILE) {
		t.Fatalf("new dial above the soft-limit watermark: %v", err)
	}
	if calls.Load() != before {
		t.Fatal("file pressure reached the platform callback")
	}
	if err = target.SetDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	unexpected, err := target.AcceptTCP()
	if unexpected != nil {
		unexpected.Close()
		t.Fatal("rejected dial reached the TCP peer")
	}
	var timeout net.Error
	if !errors.As(err, &timeout) || !timeout.Timeout() {
		t.Fatalf("peer failed to observe admission: %v", err)
	}
	exchange(established, peer, "existing")
	for _, f := range files {
		if err = f.Close(); err != nil {
			t.Fatal(err)
		}
	}
	reopened, second := connect()
	defer reopened.Close()
	defer second.Close()
	exchange(reopened, second, "recovered")
	if os.Getenv("CLASHOH_TEST_PRESSURE_MODE") == "vpn" && calls.Load() != before+1 {
		t.Fatal("recovered dial did not reach protection")
	}
}
