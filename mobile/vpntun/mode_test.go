//go:build with_gvisor

package vpntun_test

import (
	"fmt"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/metacubex/mihomo/mobile/protection"
	"github.com/metacubex/mihomo/mobile/vpntun"
)

func TestTemporaryModeTakesEffectKeepsItsRunAndClearsAtStop(t *testing.T) {
	home := vpnTestHome(t)
	if home == "" {
		return
	}
	var gate protection.Gate
	if status := gate.InstallDialerHook(); status != protection.Success {
		t.Fatalf("install hook: %d", status)
	}
	publishTestNetwork(t, 1)
	engine := vpntun.NewEngine(&gate)
	entry, reserved := mixedPortFixture(t)
	if err := reserved.Close(); err != nil {
		t.Fatal(err)
	}
	original := []byte(fmt.Sprintf("mixed-port: %d\nmode: rule\nrules: ['MATCH,REJECT']\n", entry.Port))
	updated := []byte(fmt.Sprintf("mixed-port: %d\nmode: rule\nlog-level: warning\nrules: ['MATCH,REJECT']\n", entry.Port))
	options := vpntun.ProxyOptions{Home: home, NetworkGeneration: 1}
	origin, received := httpOutboundTarget(t)
	refused := func() {
		t.Helper()
		before := received.Load()
		transport := &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: entry.String()}), DisableKeepAlives: true}
		defer transport.CloseIdleConnections()
		client := &http.Client{Transport: transport, Timeout: 2 * time.Second}
		if reply, err := client.Get(origin.URL + "/blocked"); err == nil {
			_ = reply.Body.Close()
			if reply.StatusCode == http.StatusOK {
				t.Fatal("the rejected path returned the origin's success")
			}
		}
		if received.Load() != before {
			t.Fatal("the configured rejected path reached the origin")
		}
	}

	if started := engine.StartProxy(1, original, options); started.State != "running" {
		t.Fatalf("initial start: %+v", started)
	}
	defer engine.Stop(1)
	if present := engine.SessionMode(1, ""); present.Code != "" || present.Mode != "rule" || present.Temporary {
		t.Fatalf("initial config mode: %+v", present)
	}
	refused()
	if invalid := engine.SessionMode(1, "unknown"); invalid.Code == "" || invalid.Mode != "rule" || invalid.Temporary {
		t.Fatalf("invalid mode changed runtime: %+v", invalid)
	}
	if stale := engine.SessionMode(2, "direct"); stale.Code == "" || stale.Mode != "" {
		t.Fatalf("stale generation accepted a mode: %+v", stale)
	}
	if changed := engine.SessionMode(1, "direct"); changed.Code != "" || changed.Mode != "direct" || !changed.Temporary {
		t.Fatalf("session mode was not applied: %+v", changed)
	}
	queryProxy(t, "http", entry, origin.URL+"/temporary", "received /temporary")

	if reloaded := engine.Reload(1, 1, updated); !reloaded.Applied || reloaded.ProfileRevision != 2 {
		t.Fatalf("reload did not update the configuration: %+v", reloaded)
	}
	if present := engine.SessionMode(1, ""); present.Mode != "direct" || !present.Temporary || present.Code != "" {
		t.Fatalf("reload replaced the run's temporary mode: %+v", present)
	}
	queryProxy(t, "http", entry, origin.URL+"/same-run", "received /same-run")
	if stopped := engine.Stop(1); stopped.State != "stopped" {
		t.Fatalf("stop: %+v", stopped)
	}
	if stale := engine.SessionMode(1, "global"); stale.Code == "" || stale.Mode != "" {
		t.Fatalf("closed generation continued to own a mode: %+v", stale)
	}
	if started := engine.StartProxy(2, updated, options); started.State != "running" {
		t.Fatalf("restart: %+v", started)
	}
	defer engine.Stop(2)
	if present := engine.SessionMode(2, ""); present.Code != "" || present.Mode != "rule" || present.Temporary {
		t.Fatalf("a previous session mode leaked across restart: %+v", present)
	}
	refused()
}
