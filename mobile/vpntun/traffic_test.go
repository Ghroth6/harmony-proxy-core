//go:build with_gvisor

package vpntun_test

import (
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"github.com/metacubex/mihomo/mobile/protection"
	"github.com/metacubex/mihomo/mobile/vpntun"
	"golang.org/x/net/proxy"
)

func TestTrafficObservationCountsExactSOCKSPayloadPerRun(t *testing.T) {
	home := vpnTestHome(t)
	if home == "" {
		return
	}
	var gate protection.Gate
	if installed := gate.InstallDialerHook(); installed != protection.Success {
		t.Fatalf("install: %d", installed)
	}
	engine := vpntun.NewEngine(&gate)
	publishTestNetwork(t, 1)
	options := vpntun.ProxyOptions{Home: home, NetworkGeneration: 1}
	port, held := mixedPortFixture(t)
	if err := held.Close(); err != nil {
		t.Fatal(err)
	}
	input := []byte(fmt.Sprintf("mode: rule\nsocks-port: %d\nrules: ['MATCH,DIRECT']\n", port.Port))
	if got := engine.Traffic(1); got.Sample != nil || got.Code != "TRAFFIC_RUN_UNAVAILABLE" {
		t.Fatalf("unowned observation returned values: %+v", got)
	}
	if got := engine.StartProxy(1, input, options); got.State != "running" {
		t.Fatalf("start: %+v", got)
	}
	defer engine.Stop(1)
	idle := engine.Traffic(1)
	if idle.Sample == nil || idle.Sample.UploadBytes != 0 || idle.Sample.DownloadBytes != 0 {
		t.Fatalf("observed idle run: %+v", idle)
	}

	origin, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer origin.Close()
	upload := []byte("15 bytes sent!!")
	download := []byte("controlled response payload")
	served := make(chan error, 1)
	go func() {
		remote, err := origin.Accept()
		if err != nil {
			served <- err
			return
		}
		defer remote.Close()
		if err := remote.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
			served <- err
			return
		}
		message := make([]byte, len(upload))
		if _, err := io.ReadFull(remote, message); err != nil {
			served <- err
			return
		}
		if string(message) != string(upload) {
			served <- fmt.Errorf("origin saw %q", message)
			return
		}
		_, err = remote.Write(download)
		served <- err
	}()
	forwarder, err := proxy.SOCKS5("tcp", port.String(), nil, &net.Dialer{Timeout: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	via, err := forwarder.Dial("tcp", origin.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer via.Close()
	if err := via.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := via.Write(upload); err != nil {
		t.Fatal(err)
	}
	response := make([]byte, len(download))
	if _, err := io.ReadFull(via, response); err != nil {
		t.Fatal(err)
	}
	if string(response) != string(download) {
		t.Fatalf("client saw %q", response)
	}
	if err := <-served; err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)
	got := engine.Traffic(1)
	if got.Sample == nil || got.Generation != 1 || got.Sample.ElapsedMs <= idle.Sample.ElapsedMs ||
		got.Sample.UploadBytes != 15 || got.Sample.DownloadBytes != 27 {
		if got.Sample != nil {
			t.Fatalf("actual routed payload counts: %+v", *got.Sample)
		}
		t.Fatalf("traffic unavailable: %+v", got)
	}
	t.Logf("actual SOCKS payload: upload=%d B download=%d B", got.Sample.UploadBytes, got.Sample.DownloadBytes)
	if result := engine.Stop(1); result.State != "stopped" {
		t.Fatalf("stop: %+v", result)
	}
	if old := engine.Traffic(1); old.Sample != nil || old.Code != "TRAFFIC_RUN_UNAVAILABLE" {
		t.Fatalf("stopped run: %+v", old)
	}
	if result := engine.StartProxy(2, input, options); result.State != "running" {
		t.Fatalf("restart: %+v", result)
	}
	defer engine.Stop(2)
	if start := engine.Traffic(2); start.Sample == nil || start.Sample.UploadBytes != 0 || start.Sample.DownloadBytes != 0 {
		t.Fatalf("new run inherited old bytes: %+v", start)
	}
	if old := engine.Traffic(1); old.Sample != nil {
		t.Fatalf("old run saw new values: %+v", old)
	}
}
