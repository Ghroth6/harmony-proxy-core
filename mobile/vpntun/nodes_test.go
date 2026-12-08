//go:build with_gvisor

package vpntun_test

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/metacubex/mihomo/mobile/protection"
	"github.com/metacubex/mihomo/mobile/vpntun"
)

func TestLiveChoiceOnlyDisconnectsTheSelectedChainAndRestoresByProfile(t *testing.T) {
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
	store := &nodeStore{profiles: make(map[string]map[string]string)}
	if !engine.InstallNodePreferences(store) {
		t.Fatal("new engine rejected node preferences")
	}
	entry, udp := mixedPortFixture(t)
	_ = udp.Close()
	related, other := startEcho(t), startEcho(t)
	raw := []byte(fmt.Sprintf(`mixed-port: %d
proxy-groups:
  - {name: Outer, type: select, proxies: [Inner]}
  - {name: Inner, type: select, proxies: [DIRECT, REJECT]}
  - {name: Unrelated, type: select, proxies: [DIRECT]}
  - {name: Hidden, type: select, hidden: true, proxies: [DIRECT]}
rules:
  - DST-PORT,%d,Outer
  - MATCH,Unrelated
`, entry.Port, related.Port))
	options := vpntun.ProxyOptions{Home: home, NetworkGeneration: 1, ConfigurationID: "alpha"}
	if state := engine.StartProxy(1, raw, options); state.State != "running" {
		t.Fatalf("start proxy: %+v", state)
	}
	defer engine.Stop(1)
	req := vpntun.NodeRequest{RunIdentity: vpntun.RunIdentity{Generation: 1, ProfileRevision: 1, ConfigurationID: "alpha"}, Action: "query"}
	current := engine.Nodes(req)
	if current.Code != "" || len(current.Groups) != 3 || current.Groups[0].Name != "Outer" ||
		current.Groups[0].Members[0].Kind != "group" || current.Groups[0].Members[0].Name != "Inner" ||
		current.Groups[1].Now != "DIRECT" || current.Groups[2].Name != "Unrelated" {
		t.Fatalf("live nested directory: %+v", current)
	}
	throughGroup := connectEcho(t, entry, related)
	untouched := connectEcho(t, entry, other)
	echo(t, throughGroup)
	echo(t, untouched)

	req.Action, req.Group, req.Member, req.Revision = "select", "Inner", "DIRECT", current.Groups[1].Revision
	stale := req
	stale.Member, stale.Revision = "REJECT", "obsolete-directory"
	if rejected := engine.Nodes(stale); rejected.Selected || rejected.Code != "NODES_LIST_CHANGED" || store.writes != 0 {
		t.Fatalf("stale selection changed persisted or live state: %+v", rejected)
	}
	echo(t, throughGroup)
	if result := engine.Nodes(req); !result.Selected || result.Changed || result.Closed != 0 || store.writes != 0 {
		t.Fatalf("repeat changed or closed live connections: %+v", result)
	}
	echo(t, throughGroup)
	req.Member = "REJECT"
	if result := engine.Nodes(req); !result.Selected || !result.Changed || result.Persistence != "saved" ||
		result.Closed != 1 || result.CloseFailed != 0 || store.profiles["alpha"]["Inner"] != "REJECT" {
		t.Fatalf("actual transition or persistence missing: %+v", result)
	}
	assertEchoClosed(t, throughGroup)
	echo(t, untouched)

	if reloaded := engine.Reload(1, 1, append(raw, []byte("log-level: warning\n")...)); !reloaded.Applied {
		t.Fatalf("reload: %+v", reloaded)
	}
	old := engine.Nodes(req)
	if old.Code != "NODES_RUN_CHANGED" || old.Selected || old.Closed != 0 || store.writes != 1 {
		t.Fatalf("stale page affected reloaded profile: %+v", old)
	}
	req.Action, req.ProfileRevision = "query", 2
	if current = engine.Nodes(req); current.Code != "" || current.Groups[1].Now != "REJECT" {
		t.Fatalf("same-name choice did not restore following reload: %+v", current)
	}
	echo(t, untouched)
	req.Action, req.Member, req.Revision = "select", "ABSENT", current.Groups[1].Revision
	if result := engine.Nodes(req); result.Code != "NODES_MEMBER_MISSING" || result.Selected || result.Closed != 0 || store.writes != 1 {
		t.Fatalf("an absent name changed the live or saved choice: %+v", result)
	}
	store.fail = true
	req.Member = "DIRECT"
	if result := engine.Nodes(req); !result.Selected || !result.Changed || result.Persistence != "failed" ||
		result.Groups[1].Now != "DIRECT" || store.profiles["alpha"]["Inner"] != "REJECT" {
		t.Fatalf("failed storage was mistaken for failed runtime selection: %+v", result)
	}
	echo(t, connectEcho(t, entry, related))
	store.fail = false

	if state := engine.Stop(1); state.State != "stopped" {
		t.Fatalf("stop: %+v", state)
	}
	options.ConfigurationID = "beta"
	if state := engine.StartProxy(2, raw, options); state.State != "running" {
		t.Fatalf("start beta: %+v", state)
	}
	defer engine.Stop(2)
	req.Action, req.Generation, req.ProfileRevision, req.ConfigurationID = "query", 2, 1, "beta"
	if current = engine.Nodes(req); current.Code != "" || current.Groups[1].Now != "DIRECT" {
		t.Fatalf("preference leaked to another saved entry: %+v", current)
	}
	if state := engine.Stop(2); state.State != "stopped" {
		t.Fatalf("stop beta: %+v", state)
	}
	options.ConfigurationID = "alpha"
	if state := engine.StartProxy(3, raw, options); state.State != "running" {
		t.Fatalf("restart alpha: %+v", state)
	}
	defer engine.Stop(3)
	req.Generation, req.ConfigurationID = 3, "alpha"
	if current = engine.Nodes(req); current.Code != "" || current.Groups[1].Now != "REJECT" {
		t.Fatalf("failed save replaced the previous persisted name: %+v", current)
	}
	automatic := []byte(fmt.Sprintf("mixed-port: %d\nproxy-groups:\n - {name: Inner, type: fallback, proxies: [DIRECT, REJECT], url: 'http://127.0.0.1:%d'}\nrules: ['MATCH,Inner']\n", entry.Port, related.Port))
	if reloaded := engine.Reload(3, 1, automatic); !reloaded.Applied {
		t.Fatalf("reload with automatic group: %+v", reloaded)
	}
	req.ProfileRevision = 2
	if current = engine.Nodes(req); current.Code != "" || len(current.Groups) != 1 || current.Groups[0].Type != "fallback" ||
		current.Groups[0].Members[0].Selectable || len(store.profiles["alpha"]) != 0 {
		t.Fatalf("automatic group was pinned by a stale manual choice: %+v", current)
	}
}

func TestLiveDirectoryPreservesDuplicateMembersButOnlyTheFirstNameIsSelectable(t *testing.T) {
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
	entry, udp := mixedPortFixture(t)
	_ = udp.Close()
	raw := []byte(fmt.Sprintf(`mixed-port: %d
proxy-providers:
  first:
    type: inline
    payload: [{name: Same, type: http, server: 127.0.0.1, port: 12340}]
  second:
    type: inline
    payload: [{name: Same, type: http, server: 127.0.0.1, port: 12341}]
proxy-groups:
  - {name: Pick, type: select, proxies: [DIRECT], use: [first, second]}
rules: ['MATCH,Pick']
`, entry.Port))
	if state := engine.StartProxy(1, raw, vpntun.ProxyOptions{Home: home, NetworkGeneration: 1, ConfigurationID: "duplicate"}); state.State != "running" {
		t.Fatalf("start duplicate fixture: %+v", state)
	}
	defer engine.Stop(1)
	query := vpntun.NodeRequest{RunIdentity: vpntun.RunIdentity{Generation: 1, ProfileRevision: 1, ConfigurationID: "duplicate"}, Action: "query"}
	dir := engine.Nodes(query)
	if dir.Code != "" || len(dir.Groups) != 1 || len(dir.Groups[0].Members) != 3 {
		t.Fatalf("directory discarded duplicate members: %+v", dir)
	}
	members := dir.Groups[0].Members
	if members[1].Name != "Same" || members[1].Provider != "first" || !members[1].Selectable ||
		members[2].Name != "Same" || members[2].Provider != "second" || members[2].Selectable {
		t.Fatalf("unexpected duplicate choice semantics: %+v", members)
	}
	query.Action, query.Group, query.Member, query.Revision = "select", "Pick", "Same", "retired-directory"
	if result := engine.Nodes(query); result.Code != "NODES_LIST_CHANGED" || result.Selected || result.Closed != 0 {
		t.Fatalf("retired directory changed the selection: %+v", result)
	}
	query.Revision = dir.Groups[0].Revision
	if result := engine.Nodes(query); result.Code != "" || !result.Changed || result.Groups[0].Now != "Same" {
		t.Fatalf("fixed selector rejected an available first name: %+v", result)
	}
}

type nodeStore struct {
	profiles map[string]map[string]string
	reads    int
	writes   int
	fail     bool
}

func (s *nodeStore) Read(_, profile string) (map[string]string, error) {
	s.reads++
	return maps.Clone(s.profiles[profile]), nil
}

func (s *nodeStore) Write(_, profile string, choices map[string]string) error {
	s.writes++
	if s.fail {
		return errors.New("write refused")
	}
	s.profiles[profile] = maps.Clone(choices)
	return nil
}

func startEcho(t *testing.T) *net.TCPAddr {
	t.Helper()
	s, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	go func() {
		for {
			conn, err := s.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}()
		}
	}()
	return s.Addr().(*net.TCPAddr)
}

func connectEcho(t *testing.T, proxy, target *net.TCPAddr) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp4", proxy.String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	request := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	if _, err := io.WriteString(conn, request); err != nil {
		t.Fatal(err)
	}
	response, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
	if err != nil || response.StatusCode != http.StatusOK {
		t.Fatalf("open proxy stream: %v %v", response, err)
	}
	return conn
}

func echo(t *testing.T, conn net.Conn) {
	t.Helper()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.WriteString(conn, "p"); err != nil {
		t.Fatal(err)
	}
	var result [1]byte
	if _, err := io.ReadFull(conn, result[:]); err != nil || result[0] != 'p' {
		t.Fatalf("expected live echo: %q %v", result, err)
	}
}

func assertEchoClosed(t *testing.T, conn net.Conn) {
	t.Helper()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = io.WriteString(conn, "p")
	var result [1]byte
	if _, err := conn.Read(result[:]); err == nil {
		t.Fatal("related prior connection remained open")
	} else if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
		t.Fatalf("related connection did not settle: %v", timeout)
	}
}

func TestProfileStoreSelectedPausesSavedPreferences(t *testing.T) {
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
	store := &nodeStore{profiles: map[string]map[string]string{"alpha": {"Pick": "REJECT"}}}
	if !engine.InstallNodePreferences(store) {
		t.Fatal("new engine rejected node preferences")
	}
	entry, udp := mixedPortFixture(t)
	_ = udp.Close()
	raw := []byte(fmt.Sprintf("mixed-port: %d\nproxy-groups:\n - {name: Pick, type: select, proxies: [DIRECT, REJECT, PASS]}\nrules: ['MATCH,Pick']\n", entry.Port))
	disabled := append(append([]byte(nil), raw...), []byte("profile: {store-selected: false}\n")...)
	options := vpntun.ProxyOptions{Home: home, NetworkGeneration: 1, ConfigurationID: "alpha"}
	if state := engine.StartProxy(1, disabled, options); state.State != "running" {
		t.Fatalf("start with saving disabled: %+v", state)
	}
	defer engine.Stop(1)
	query := vpntun.NodeRequest{RunIdentity: vpntun.RunIdentity{Generation: 1, ProfileRevision: 1, ConfigurationID: "alpha"}, Action: "query"}
	dir := engine.Nodes(query)
	if dir.Code != "" || dir.StoreSelected || dir.Persistence != "not-requested" || len(dir.Groups) != 1 || dir.Groups[0].Now != "DIRECT" {
		t.Fatalf("disabled profile did not start with its default: %+v", dir)
	}
	selectRequest := query
	selectRequest.Action, selectRequest.Group, selectRequest.Member, selectRequest.Revision = "select", "Pick", "PASS", dir.Groups[0].Revision
	if reply := engine.Nodes(selectRequest); !reply.Selected || reply.StoreSelected || reply.Persistence != "session" || reply.Groups[0].Now != "PASS" {
		t.Fatalf("disabled profile did not honor the session choice: %+v", reply)
	}
	if store.reads != 0 || store.writes != 0 || store.profiles["alpha"]["Pick"] != "REJECT" {
		t.Fatalf("session selection altered disk preferences: %+v", store)
	}
	if state := engine.Stop(1); state.State != "stopped" {
		t.Fatalf("stop: %+v", state)
	}
	if state := engine.StartProxy(2, raw, options); state.State != "running" {
		t.Fatalf("restart with saving enabled by default: %+v", state)
	}
	defer engine.Stop(2)
	query.Generation = 2
	if dir := engine.Nodes(query); !dir.StoreSelected || len(dir.Groups) != 1 || dir.Groups[0].Now != "REJECT" || store.writes != 0 {
		t.Fatalf("prior preference did not resume: %+v", dir)
	}
}
