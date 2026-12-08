package ntp

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/proxydialer"
	clock "github.com/metacubex/mihomo/ntp"
	M "github.com/metacubex/sing/common/metadata"
)

type pipeDialer struct {
	proxydialer.SingDialer
	conn net.Conn
}

func (p pipeDialer) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	return p.conn, nil
}

func TestRunStopInterruptsNTPReadAndFinishesOffsetReset(t *testing.T) {
	local, peer := net.Pipe()
	defer peer.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	srv := &Service{ctx: ctx, cancel: cancel, ticker: time.NewTicker(time.Hour), dialer: runDialer{pipeDialer{conn: local}}, done: func() { close(done) }}
	clock.SetOffset(time.Second)
	defer clock.SetOffset(0)
	srv.Start()
	_ = peer.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := io.ReadFull(peer, make([]byte, 48)); err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("NTP still waiting for reply")
	}
	if offset := clock.GetOffset(); offset != 0 {
		t.Fatalf("worker released before offset reset: %v", offset)
	}
}
