//go:build linux && with_gvisor && !no_zerotier

package vpntun_test

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/metacubex/mihomo/mobile/profile"
	"github.com/metacubex/mihomo/mobile/protection"
	"github.com/metacubex/mihomo/mobile/vpntun"
	zt "github.com/metacubex/zerotier-go"
)

func TestOfflinePrivateController(t *testing.T) {
	exe := os.Getenv("CLASHOH_CONTROLLER_EXE")
	if exe == "" {
		t.Skip("needs isolated private-controller fixture")
	}
	appHome := vpnTestHome(t, 75*time.Second)
	if appHome == "" {
		return
	}
	// Check the enclosing Linux network namespace before starting a controller.
	ifaces, err := net.Interfaces()
	if err != nil || len(ifaces) != 2 {
		t.Fatal("expected loopback and a single fixture dummy interface")
	}
	for _, nic := range ifaces {
		if nic.Name != "lo" && nic.Name != "ztfx" {
			t.Fatal("unexpected namespace interface")
		}
	}
	home := t.TempDir()
	root, err := zt.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	client, err := zt.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	world := zt.World{
		Type: zt.WorldTypePlanet, ID: 0x46495854555245, Timestamp: 1, UpdatesMustBeSignedBy: root.PublicKey(),
		Roots: []zt.WorldRoot{{Identity: root, Endpoints: []netip.AddrPort{netip.MustParseAddrPort("192.0.2.11:39993")}}},
	}
	unsigned, err := world.AppendTo(nil, true)
	if err != nil {
		t.Fatal(err)
	}
	world.Signature, err = root.Sign(unsigned)
	if err != nil {
		t.Fatal(err)
	}
	planet, err := world.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	var tokenBytes [32]byte
	if _, err := rand.Read(tokenBytes[:]); err != nil {
		t.Fatal(err)
	}
	token := fmt.Sprintf("%x", tokenBytes)
	for name, data := range map[string][]byte{
		"identity.secret": []byte(root.SecretString()), "identity.public": []byte(root.PublicString()),
		"planet": planet, "authtoken.secret": []byte(token),
		"local.conf": []byte(`{"settings":{"primaryPort":39993,"portMappingEnabled":false,"allowTcpFallbackRelay":false,"allowManagementFrom":["127.0.0.1/32"],"bind":["192.0.2.11"]}}`),
	} {
		if err = os.WriteFile(filepath.Join(home, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	daemon := exec.Command(exe, "-U", "-p39993", home)
	daemon.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGTERM}
	var daemonLog bytes.Buffer
	daemon.Stdout = &daemonLog
	daemon.Stderr = &daemonLog
	if err = daemon.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		daemon.Process.Signal(syscall.SIGTERM)
		_ = daemon.Wait()
		if t.Failed() {
			t.Logf("native daemon: %.900s", daemonLog.String())
		}
	}()
	api := &http.Client{Timeout: time.Second, Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}}
	do := func(method, path, body string) (map[string]any, error) {
		req, err := http.NewRequest(method, "http://127.0.0.1:39993"+path, strings.NewReader(body))
		if err != nil {
			return nil, err
		}
		req.Header.Set("X-ZT1-AUTH", token)
		req.Header.Set("Content-Type", "application/json")
		resp, err := api.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			return nil, fmt.Errorf("%s %s -> %d", method, path, resp.StatusCode)
		}
		var data map[string]any
		err = json.NewDecoder(resp.Body).Decode(&data)
		return data, err
	}
	for until := time.Now().Add(8 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		data, e := do("GET", "/status", "")
		if e == nil && data["address"] == root.Address().String() {
			break
		}
		if time.Now().After(until) {
			t.Fatalf("isolated controller startup: %v", e)
		}
	}
	post := func(path, input string) map[string]any {
		t.Helper()
		data, e := do("POST", path, input)
		if e != nil {
			t.Fatal(e)
		}
		return data
	}
	netroot := "/controller/network/"
	network := post(netroot+root.Address().String()+"______", `{"private":true,"name":"offline-fixture","routes":[{"target":"10.78.98.0/24","via":null}],"v4AssignMode":"zt","ipAssignmentPools":[{"ipRangeStart":"10.78.98.100","ipRangeEnd":"10.78.98.200"}]}`)
	id, ok := network["id"].(string)
	if !ok || len(id) != 16 || network["private"] != true {
		t.Fatal("failed to create private network")
	}
	ctl := netroot + id + "/member/"
	post(ctl+root.Address().String(), `{"authorized":true,"ipAssignments":["10.78.98.1"]}`)
	post("/network/"+id, `{"allowManaged":true}`)
	var endpoint net.Listener
	for until := time.Now().Add(12 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		endpoint, err = net.Listen("tcp4", "10.78.98.1:4320")
		if err == nil {
			break
		}
		if time.Now().After(until) {
			n, _ := do("GET", "/network/"+id, "")
			t.Fatalf("official peer interface: status=%v addresses=%v: %v", n["status"], n["assignedAddresses"], err)
		}
	}
	defer endpoint.Close()
	var seen atomic.Int32
	origin := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h, _, _ := net.SplitHostPort(r.RemoteAddr)
		if h != "10.78.98.2" {
			http.Error(w, "wrong source", 403)
			return
		}
		seen.Add(1)
		fmt.Fprint(w, "private controller authorized member")
	})}
	go origin.Serve(endpoint)
	defer origin.Close()
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("10.78.98.1"), Port: 4321})
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	go func() {
		var b [128]byte
		n, from, err := udp.ReadFromUDP(b[:])
		if err == nil && from.IP.String() == "10.78.98.2" {
			udp.WriteToUDP(append([]byte("echo "), b[:n]...), from)
		}
	}()
	files := profile.ReferencedFileRoot(appHome, "private-zt")
	if e := os.MkdirAll(files, 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(files, "offline.planet"), planet, 0600); e != nil {
		t.Fatal(e)
	}
	var gate protection.Gate
	if code := gate.InstallDialerHook(); code != protection.Success {
		t.Fatal(code)
	}
	publishTestNetwork(t, 1)
	entry, res := mixedPortFixture(t)
	res.Close()
	raw := []byte(fmt.Sprintf("mixed-port: %d\nlog-level: info\nproxies:\n  - {name: managed, type: zerotier, network: '%s', identity-secret: '%s', planet: offline.planet, tcp-fallback-mode: disable, primary-port: 39996, secondary-port: 39997, udp: true}\nrules: ['MATCH,managed']\n", entry.Port, id, client.SecretString()))
	engine := vpntun.NewEngine(&gate)
	options := vpntun.ProxyOptions{Home: appHome, ConfigurationID: "private-zt", NetworkGeneration: 1}
	if s := engine.StartProxy(1, raw, options); s.State != "running" {
		t.Fatalf("ordinary start: %+v", s)
	}
	defer engine.Stop(1)
	via := &url.URL{Scheme: "socks5", Host: entry.String()}
	denied := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(via), DisableKeepAlives: true}, Timeout: 4 * time.Second}
	resp, e := denied.Get("http://10.78.98.1:4320/before")
	if resp != nil {
		resp.Body.Close()
	}
	if e == nil || seen.Load() != 0 {
		t.Fatal("unauthorized member reached private origin")
	}
	member, e := do("GET", ctl+client.Address().String(), "")
	if e != nil || member["authorized"] != false {
		t.Fatalf("controller did not see an unauthorized member: %v, authorized=%v", e, member["authorized"])
	}
	t.Log("controller observed unauthorized member; application request did not reach the origin")
	if s := engine.Stop(1); s.State != "stopped" {
		t.Fatalf("stop denied run: %+v", s)
	}
	allowed := post(ctl+client.Address().String(), `{"authorized":true,"ipAssignments":["10.78.98.2"]}`)
	if allowed["authorized"] != true {
		t.Fatal("controller did not authorize client")
	}
	if s := engine.StartProxy(2, raw, options); s.State != "running" {
		t.Fatalf("restart after member approval: %+v", s)
	}
	defer engine.Stop(2)
	queryProxyWithTimeout(t, "socks5", entry, "http://10.78.98.1:4320/authorized", "private controller authorized member", 15*time.Second)
	queryProtocolUDP(t, entry, "10.78.98.1:4321")
	if seen.Load() != 1 {
		t.Fatal("expected one authorized connection at the remote host")
	}
	if s := engine.Stop(2); s.State != "stopped" {
		t.Fatalf("normal stop %+v", s)
	}
	assertPortReusable(t, entry)
	physical, err := net.ListenUDP("udp4", &net.UDPAddr{Port: 39996})
	if err != nil {
		t.Fatalf("physical ZeroTier port remained in use: %v", err)
	}
	physical.Close()
	post(ctl+client.Address().String(), `{"authorized":false}`)
	member, err = do("GET", ctl+client.Address().String(), "")
	if err != nil || member["authorized"] != false {
		t.Fatalf("controller did not revoke the previously authorized member: %v", err)
	}
	if s := engine.StartProxy(3, raw, options); s.State != "running" {
		t.Fatalf("restart with previously authorized state: %+v", s)
	}
	defer engine.Stop(3)
	resp, err = denied.Get("http://10.78.98.1:4320/after-revocation")
	if resp != nil {
		resp.Body.Close()
	}
	if err == nil || seen.Load() != 1 {
		t.Fatal("revoked member reached the origin using its old managed state")
	}
	if stopped := engine.Stop(3); stopped.State != "stopped" {
		t.Fatalf("stop revoked run: %+v", stopped)
	}
	assertPortReusable(t, entry)
	t.Log("authorized member reached the official peer by TCP and UDP; after deauthorization its fresh request on the same persistent state was refused")
}
