//go:build with_gvisor

package vpntun_test

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/metacubex/mihomo/listener"
	"github.com/metacubex/mihomo/mobile/protection"
	"github.com/metacubex/mihomo/mobile/vpntun"
)

func TestStopClosesAcceptedProxySockets(t *testing.T) {
	home := vpnTestHome(t)
	if home == "" {
		return
	}
	publishTestNetwork(t, 1)
	engine := vpntun.NewEngine(&protection.Gate{})
	for i, kind := range []string{"port", "socks-port", "mixed-port", "named-http"} {
		t.Run(kind, func(t *testing.T) {
			addr, reservation := mixedPortFixture(t)
			reservation.Close()
			generation := uint64(i + 1)
			binding := fmt.Sprintf("%s: %d", kind, addr.Port)
			if kind == "named-http" {
				binding = fmt.Sprintf("listeners: [{name: local, type: http, listen: 127.0.0.1, port: %d}]", addr.Port)
			}
			cfg := []byte(binding + "\nmode: rule\nrules: ['MATCH,DIRECT']\n")
			s := engine.StartProxy(generation, cfg, vpntun.ProxyOptions{Home: home, NetworkGeneration: 1})
			if s.State != "running" {
				t.Fatal(s)
			}
			t.Cleanup(func() { engine.Stop(generation) })
			dial := func() net.Conn {
				c, err := net.DialTimeout("tcp", addr.String(), time.Second)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { c.Close() })
				c.SetDeadline(time.Now().Add(3 * time.Second))
				return c
			}
			idle := dial()
			switch kind {
			case "port", "named-http":
				if _, err := io.WriteString(idle, "GET / HTTP/1.1\r\nHost: "); err != nil {
					t.Fatal(err)
				}
				// The accept loop must have dequeued the first connection to
				// acknowledge the following one.
				probe := dial()
				if _, err := io.WriteString(probe, "CONNECT 127.0.0.1:1 HTTP/1.1\r\nHost: 127.0.0.1:1\r\n\r\n"); err != nil {
					t.Fatal(err)
				}
				line, err := bufio.NewReader(probe).ReadString('\n')
				if err != nil || !strings.Contains(line, "200") {
					t.Fatal(line, err)
				}
				probe.Close()
			default:
				if _, err := idle.Write([]byte{5, 1, 0}); err != nil {
					t.Fatal(err)
				}
				var greeting [2]byte
				if _, err := io.ReadFull(idle, greeting[:]); err != nil || !bytes.Equal(greeting[:], []byte{5, 0}) {
					t.Fatal(greeting, err)
				}
				if kind == "socks-port" {
					// UDP ASSOCIATE keeps this TCP control socket for its entire
					// lifetime without creating a TCP tunnel tracker.
					if _, err := idle.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
						t.Fatal(err)
					}
					var reply [10]byte
					if _, err := io.ReadFull(idle, reply[:]); err != nil || reply[1] != 0 {
						t.Fatal(reply, err)
					}
				}
			}
			reading, stopReads, readsDone := make(chan struct{}), make(chan struct{}), make(chan struct{})
			go func() {
				defer close(readsDone)
				listener.GetPorts()
				close(reading)
				for {
					select {
					case <-stopReads:
						return
					default:
						listener.GetPorts()
					}
				}
			}()
			<-reading
			result := engine.Stop(generation)
			close(stopReads)
			<-readsDone
			if result.State != "stopped" {
				t.Fatal(result)
			}
			idle.SetReadDeadline(time.Now().Add(time.Second))
			var b [1]byte
			if _, err := idle.Read(b[:]); err == nil {
				t.Fatal("old accepted connection remains usable")
			} else if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
				t.Fatal("old accepted socket still open", err)
			}
		})
	}
}
