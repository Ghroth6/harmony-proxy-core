package protection_test

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/dialer"
	"github.com/metacubex/mihomo/mobile/protection"
)

func TestPhysicalDialUsesThePlatformResultBeforeConnect(t *testing.T) {
	var gate protection.Gate
	if status := gate.InstallDialerHook(); status != protection.Success {
		t.Fatalf("install hook: %d", status)
	}
	t.Cleanup(func() { dialer.DefaultSocketHook = nil })
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	var platformCalls atomic.Int32
	status := gate.Register(1, func(generation, request uint64, fd uintptr) int32 {
		if generation != 1 || request == 0 || fd == 0 {
			t.Errorf("platform obtained invalid socket call: %d %d %d", generation, request, fd)
		}
		if platformCalls.Add(1) == 1 {
			return protection.PlatformFailure
		}
		return protection.Success
	})
	if status != protection.Success {
		t.Fatalf("register: %d", status)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	dial := func() (net.Conn, error) {
		return dialer.DialContext(ctx, "tcp4", listener.Addr().String())
	}
	conn, err := dial()
	var failure protection.Error
	if conn != nil || !errors.As(err, &failure) || failure.Code != protection.PlatformFailure {
		t.Fatalf("rejected platform result allowed dial: %v, %v", conn, err)
	}
	if err = listener.SetDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if accepted, err := listener.AcceptTCP(); accepted != nil || err == nil {
		t.Fatalf("rejected connection reached target: %v, %v", accepted, err)
	}
	if err = listener.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	conn, err = dial()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	accepted, err := listener.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	accepted.Close()
	if status = gate.Unregister(1); status != protection.Success {
		t.Fatalf("unregister: %d", status)
	}
	if conn, err = dial(); conn != nil || !errors.As(err, &failure) || failure.Code != protection.Inactive {
		t.Fatalf("after unregister: %v, %v", conn, err)
	}
	if platformCalls.Load() != 2 {
		t.Fatalf("unexpected platform call count: %d", platformCalls.Load())
	}
}
