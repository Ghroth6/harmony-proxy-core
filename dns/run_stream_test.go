package dns

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/metacubex/mihomo/tunnel"
	D "github.com/miekg/dns"
)

func waitStreamClosure(t *testing.T, closed <-chan error) {
	t.Helper()
	select {
	case err := <-closed:
		if err == nil {
			t.Fatal("DNS stream still delivered data")
		}
		if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
			t.Fatalf("DNS stream stayed open: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("old-generation DNS stream was not interrupted")
	}
}

func TestTruncatedDNSRunClosesRetryStream(t *testing.T) {
	tcp, udp := ReserveTestDNSPorts(t)
	defer tcp.Close()
	defer udp.Close()
	addr := tcp.Addr().String()
	read := make(chan struct{})
	closed := make(chan error, 1)
	go func() {
		data := make([]byte, 4096)
		n, peer, err := udp.ReadFrom(data)
		if err != nil {
			closed <- err
			return
		}
		var request D.Msg
		if err = request.Unpack(data[:n]); err != nil {
			closed <- err
			return
		}
		reply := new(D.Msg).SetReply(&request)
		reply.Truncated = true
		msg, err := reply.Pack()
		if err == nil {
			_, err = udp.WriteTo(msg, peer)
		}
		if err != nil {
			closed <- err
			return
		}
		conn, err := tcp.Accept()
		if err != nil {
			closed <- err
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		stream := &D.Conn{Conn: conn}
		if _, err = stream.ReadMsg(); err != nil {
			closed <- err
			return
		}
		close(read)
		_, err = conn.Read(make([]byte, 1))
		closed <- err
	}()
	run := tunnel.NewRun()
	defer run.Seal()
	r := NewResolver(Config{Run: run, Main: []NameServer{{Net: "udp", Addr: addr}}})
	q := new(D.Msg).SetQuestion("truncate.invalid.", D.TypeTXT)
	result := make(chan error, 1)
	go func() { _, err := r.ExchangeContext(context.Background(), q); result <- err }()
	awaitWorker(t, read)
	run.Seal()
	waitStreamClosure(t, closed)
	if err := run.Wait(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-result:
		if err == nil {
			t.Fatal("missing exchange failure")
		}
	case <-time.After(time.Second):
		t.Fatal("resolver did not retire")
	}
}

func TestDNSOverTLSRunClosesActiveAndIdleStreams(t *testing.T) {
	dir := filepath.Join("..", "test", "config")
	cert, err := tls.LoadX509KeyPair(filepath.Join(dir, "example.org.pem"), filepath.Join(dir, "example.org-key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	for _, idle := range []bool{false, true} {
		t.Run(fmt.Sprintf("idle_%t", idle), func(t *testing.T) {
			l, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			read := make(chan struct{})
			closed := make(chan error, 1)
			go func() {
				conn, err := l.Accept()
				if err != nil {
					closed <- err
					return
				}
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
				s := &D.Conn{Conn: conn}
				q, err := s.ReadMsg()
				if err != nil {
					closed <- err
					return
				}
				if idle {
					if err = s.WriteMsg(new(D.Msg).SetReply(q)); err != nil {
						closed <- err
						return
					}
				}
				close(read)
				_, err = conn.Read(make([]byte, 1))
				closed <- err
			}()
			run := tunnel.NewRun()
			defer run.Seal()
			r := NewResolver(Config{Run: run, Main: []NameServer{{Net: "tls", Addr: l.Addr().String(), Params: map[string]string{"skip-cert-verify": "true"}}}})
			q := new(D.Msg).SetQuestion("tls.invalid.", D.TypeTXT)
			result := make(chan error, 1)
			go func() { _, err := r.ExchangeContext(context.Background(), q); result <- err }()
			awaitWorker(t, read)
			if idle {
				select {
				case err := <-result:
					if err != nil {
						t.Fatal(err)
					}
				case <-time.After(time.Second):
					t.Fatal("reply not received")
				}
			}
			run.Seal()
			waitStreamClosure(t, closed)
			if err := run.Wait(); err != nil {
				t.Fatal(err)
			}
		})
	}
}
