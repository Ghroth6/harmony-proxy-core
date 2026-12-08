package listener

import (
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter/inbound"
	C "github.com/metacubex/mihomo/constant"
	LH "github.com/metacubex/mihomo/listener/http"
	LT "github.com/metacubex/mihomo/listener/tunnel"
)

type namedCloseFixture struct {
	C.InboundListener
	close func() error
}

func (l namedCloseFixture) Close() error { return l.close() }

func TestHeldNamedCloseReleasesOtherListenerPorts(t *testing.T) {
	ordinary, err := LH.New("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ordinary.Close() })
	forward, err := LT.New("127.0.0.1:0", "127.0.0.1:1", "", inbound.NewListenConfig(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { forward.Close() })
	other, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	defer unblock()
	failure := errors.New("held named close failed")
	httpListener = ordinary
	tunnelTCPListeners["forward"] = forward
	inboundListeners["slow"] = namedCloseFixture{close: func() error { close(entered); <-release; return failure }}
	inboundListeners["other"] = namedCloseFixture{close: other.Close}
	result := make(chan error, 1)
	go func() { result <- CloseMobileIngress() }()
	defer func() {
		unblock()
		if err := <-result; !errors.Is(err, failure) {
			t.Error("missing listener close failure", err)
		}
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("held close never started")
	}
	for _, addr := range []string{ordinary.Address(), forward.Address(), other.Addr().String()} {
		deadline := time.Now().Add(time.Second)
		for {
			l, err := net.Listen("tcp4", addr)
			if err == nil {
				l.Close()
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s remained bound while independent Close was held: %v", addr, err)
			}
			time.Sleep(time.Millisecond)
		}
	}
}
