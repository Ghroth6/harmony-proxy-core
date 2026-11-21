//go:build with_gvisor

package vpntun_test

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/config"
	"github.com/metacubex/mihomo/mobile/protection"
	"github.com/metacubex/mihomo/mobile/vpntun"
)

func TestMobileControllerOwnsActualListenersAndPanel(t *testing.T) {
	home := vpnTestHome(t)
	if home == "" {
		return
	}
	var gate protection.Gate
	if gate.InstallDialerHook() != protection.Success {
		t.Fatal("native network gate not installed")
	}
	engine := vpntun.NewEngine(&gate)
	publishTestNetwork(t, 1)
	options := vpntun.ProxyOptions{Home: home, NetworkGeneration: 1}
	proxy, proxyUDP := mixedPortFixture(t)
	defer proxyUDP.Close()
	controller, controllerUDP := mixedPortFixture(t)
	defer controllerUDP.Close()
	base := fmt.Sprintf("mode: rule\nport: %d\nrules: ['MATCH,DIRECT']\n", proxy.Port)
	if status := engine.StartProxy(1, []byte(base), options); status.State != "running" {
		t.Fatalf("default run: %+v", status)
	}
	assertPortReusable(t, controller)
	if status := engine.Stop(1); status.State != "stopped" {
		t.Fatalf("default stop: %+v", status)
	}
	var archive bytes.Buffer
	writer := zip.NewWriter(&archive)
	index, err := writer.Create("dashboard/index.html")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(index, "<html>controlled dashboard</html>")
	if err = writer.Close(); err != nil {
		t.Fatal(err)
	}
	var invalid atomic.Bool
	var requests atomic.Uint32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if invalid.Load() {
			http.Error(w, "no archive", http.StatusBadGateway)
			return
		}
		_, _ = w.Write(archive.Bytes())
	}))
	defer origin.Close()
	configured := []byte(fmt.Sprintf("%sexternal-controller: '%s'\nexternal-ui-url: '%s'\nsecret: fixture-secret\n",
		base, controller, origin.URL+"/archive.zip"))
	if status := engine.StartProxy(2, configured, options); status.State != "running" {
		t.Fatalf("controller startup: %+v", status)
	}
	t.Cleanup(func() { engine.Stop(2) })
	client := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	request := func(method, path string, authorized bool, code int) []byte {
		t.Helper()
		req, err := http.NewRequest(method, "http://"+controller.String()+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		if authorized {
			req.Header.Set("Authorization", "Bearer fixture-secret")
		}
		response, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		body, err := io.ReadAll(response.Body)
		if err != nil || response.StatusCode != code {
			t.Fatalf("%s %s: status=%d body=%s (%v)", method, path, response.StatusCode, body, err)
		}
		return body
	}
	request("GET", "/version", false, http.StatusUnauthorized)
	if body := request("GET", "/version", true, http.StatusOK); !json.Valid(body) {
		t.Fatalf("version response is not JSON: %s", body)
	}
	request("GET", "/ui/", false, http.StatusNotFound)
	if requests.Load() != 0 {
		t.Fatal("ordinary start implicitly fetched a panel")
	}
	request("POST", "/upgrade/ui", false, http.StatusUnauthorized)
	request("POST", "/upgrade/ui", true, http.StatusOK)
	if body := request("GET", "/ui/", false, http.StatusOK); !bytes.Contains(body, []byte("controlled dashboard")) {
		t.Fatalf("wrong panel: %s", body)
	}
	invalid.Store(true)
	request("POST", "/upgrade/ui", true, http.StatusBadGateway)
	request("GET", "/ui/", false, http.StatusOK)
	request("POST", "/configs/geo", true, http.StatusNotFound)
	request("POST", "/upgrade/geo", true, http.StatusNotFound)
	if reload := engine.Reload(2, 1, configured); !reload.Applied || reload.ProfileRevision != 2 {
		t.Fatalf("same-run controller replacement: %+v", reload)
	}
	request("GET", "/ui/", false, http.StatusOK)
	req, err := http.NewRequest(http.MethodHead, "http://"+controller.String()+"/ui/", nil)
	if err != nil {
		t.Fatal(err)
	}
	head, err := client.Do(req)
	if err != nil || head.StatusCode != http.StatusOK {
		t.Fatalf("check dashboard without loading its body: %+v (%v)", head, err)
	}
	_ = head.Body.Close()

	peer, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		conn, err := peer.Accept()
		if err == nil {
			accepted <- conn
		}
	}()
	flow, err := net.DialTimeout("tcp", proxy.String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer flow.Close()
	_ = flow.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = fmt.Fprintf(flow, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", peer.Addr(), peer.Addr())
	select {
	case conn := <-accepted:
		defer conn.Close()
	case <-time.After(3 * time.Second):
		t.Fatal("proxy did not open forwarding connection")
	}
	var tracked struct {
		Connections []struct{ ID string } `json:"connections"`
	}
	if body := request("GET", "/connections", true, http.StatusOK); json.Unmarshal(body, &tracked) != nil ||
		len(tracked.Connections) != 1 {
		t.Fatalf("missing actual forwarding connection: %s", body)
	}
	request("DELETE", "/connections/"+tracked.Connections[0].ID, true, http.StatusNoContent)
	if _, err = io.ReadAll(flow); err != nil {
		t.Fatalf("selected socket did not close: %v", err)
	}
	if body := request("GET", "/connections", true, http.StatusOK); json.Unmarshal(body, &tracked) != nil ||
		len(tracked.Connections) != 0 {
		t.Fatalf("connection survived DELETE: %s", body)
	}
	if status := engine.Stop(2); status.State != "stopped" {
		t.Fatalf("stop controller: %+v", status)
	}
	assertPortReusable(t, controller)
	assertPortReusable(t, proxy)

	blocker, err := net.ListenTCP("tcp4", controller)
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Close()
	if status := engine.StartProxy(3, configured, options); status.State != "stopped" || status.Code != "CONTROLLER_LISTENER_NOT_READY" {
		t.Fatalf("controller binding failure status: %+v", status)
	}
	assertPortReusable(t, proxy)
}

func TestUnixCtl(t *testing.T) {
	home := vpnTestHome(t)
	if home == "" {
		return
	}
	var gate protection.Gate
	if gate.InstallDialerHook() != protection.Success {
		t.Fatal("native network gate not installed")
	}
	engine := vpntun.NewEngine(&gate)
	publishTestNetwork(t, 1)
	options := vpntun.ProxyOptions{Home: home, NetworkGeneration: 1}
	proxy, udp := mixedPortFixture(t)
	defer udp.Close()
	base := fmt.Sprintf("port: %d\nrules: ['MATCH,DIRECT']\n", proxy.Port)
	path := filepath.Join(home, config.MobileUnixControllerSocket)
	configured := []byte(base + "external-controller-unix: " + config.MobileUnixControllerSocket + "\n")
	if err := os.WriteFile(path, []byte("existing regular file"), 0o600); err != nil {
		t.Fatal(err)
	}
	if state := engine.StartProxy(1, configured, options); state.State != "stopped" || state.Code != "CONTROLLER_LISTENER_NOT_READY" {
		t.Fatalf("private socket collision not reported: %+v", state)
	}
	assertPortReusable(t, proxy)
	original, err := os.ReadFile(path)
	if err != nil || string(original) != "existing regular file" {
		t.Fatalf("private socket setup changed an existing regular file: %q (%v)", original, err)
	}
	if err = os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if state := engine.StartProxy(2, configured, options); state.State != "running" {
		t.Fatalf("explicit private Unix controller: %+v", state)
	}
	t.Cleanup(func() { engine.Stop(2) })
	client := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", path)
		}}}
	response, err := client.Get("http://unix/version")
	if err != nil || response.StatusCode != 200 {
		t.Fatalf("GET via native Unix socket %q: %+v (%v)", path, response, err)
	}
	_ = response.Body.Close()
	if state := engine.Stop(2); state.State != "stopped" {
		t.Fatalf("stop Unix controller: %+v", state)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("private socket path still occupied after stop: %v", err)
	}
}

func TestMobileControllerTLSRollbackAndRetireWebSocketOnReload(t *testing.T) {
	home := vpnTestHome(t)
	if home == "" {
		return
	}
	var gate protection.Gate
	if gate.InstallDialerHook() != protection.Success {
		t.Fatal("native network gate not installed")
	}
	engine := vpntun.NewEngine(&gate)
	publishTestNetwork(t, 1)
	options := vpntun.ProxyOptions{Home: home, NetworkGeneration: 1}
	proxy, proxyUDP := mixedPortFixture(t)
	defer proxyUDP.Close()
	address, udp := mixedPortFixture(t)
	defer udp.Close()
	secure, secureUDP := mixedPortFixture(t)
	defer secureUDP.Close()
	base := fmt.Sprintf("mode: rule\nport: %d\nrules: ['MATCH,DIRECT']\n", proxy.Port)
	server := httptest.NewTLSServer(http.NotFoundHandler())
	keypair := server.TLS.Certificates[0]
	server.Close()
	key, err := x509.MarshalPKCS8PrivateKey(keypair.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	certificate := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: keypair.Certificate[0]})
	privateKey := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})
	indent := func(data []byte) string {
		return "    " + strings.ReplaceAll(strings.TrimSpace(string(data)), "\n", "\n    ")
	}
	configured := []byte(fmt.Sprintf("%sexternal-controller: '%s'\nexternal-controller-tls: '%s'\n"+
		"tls:\n  certificate: |\n%s\n  private-key: |\n%s\n", base, address, secure, indent(certificate), indent(privateKey)))
	blocker, err := net.ListenTCP("tcp4", secure)
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Close()
	if state := engine.StartProxy(1, configured, options); state.State != "stopped" || state.Code != "CONTROLLER_LISTENER_NOT_READY" {
		t.Fatalf("occupied HTTPS port did not reject the whole activation: %+v", state)
	}
	assertPortReusable(t, address)
	assertPortReusable(t, proxy)
	if err = blocker.Close(); err != nil {
		t.Fatal(err)
	}
	if state := engine.StartProxy(2, configured, options); state.State != "running" || state.Code != "" {
		t.Fatalf("explicit HTTP/HTTPS restoration: %+v", state)
	}
	t.Cleanup(func() { engine.Stop(2) })
	certs := x509.NewCertPool()
	if !certs.AppendCertsFromPEM(certificate) {
		t.Fatal("cannot install ephemeral test CA")
	}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: certs},
		DisableKeepAlives: true}, Timeout: 3 * time.Second}
	resp, err := client.Get("https://" + secure.String() + "/version")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("actual HTTPS version request: %+v (%v)", resp, err)
	}
	_ = resp.Body.Close()
	socket, err := net.DialTimeout("tcp", address.String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	_ = socket.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = fmt.Fprintf(socket, "GET /connections HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\n"+
		"Connection: Upgrade\r\nSec-WebSocket-Key: ZHluYW1pY2NhbmRpZGF0ZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n", address)
	stream := bufio.NewReader(socket)
	if status, err := stream.ReadString('\n'); err != nil || !strings.Contains(status, "101") {
		t.Fatalf("actual websocket did not upgrade: %s (%v)", status, err)
	}
	if reload := engine.Reload(2, 1, []byte(base)); !reload.Applied || reload.State != "running" {
		t.Fatalf("disabling controller should preserve same run: %+v", reload)
	}
	if _, err := io.ReadAll(stream); err != nil {
		t.Fatalf("old websocket was not released: %v", err)
	}
	assertPortReusable(t, address)
	assertPortReusable(t, secure)
}
