package profile

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/metacubex/mihomo/adapter/provider"
	"github.com/metacubex/mihomo/component/resource"
	"github.com/metacubex/mihomo/config"

	"github.com/dlclark/regexp2"
)

type SavedNodes struct {
	StoreSelected bool            `json:"storeSelected"`
	Nodes         []string        `json:"nodes"`
	Groups        []SavedGroup    `json:"groups"`
	Providers     []SavedProvider `json:"providers"`
	RuleProviders []string        `json:"ruleProviders"`
}

type SavedGroup struct {
	Name              string   `json:"name"`
	Type              string   `json:"type"`
	Members           []string `json:"members"`
	SelectableMembers []string `json:"selectableMembers"`
	Providers         []string `json:"providers"`
}

type SavedProvider struct {
	Name  string   `json:"name"`
	State string   `json:"state"`
	Nodes []string `json:"nodes"`
}

// PreviewSavedNodes describes local declarations and proxy provider source copies.
// Rule providers contribute declaration names only. Preview never opens their
// resources, constructs adapters, or starts providers.
func PreviewSavedNodes(input []byte, scope MaterialScope) (SavedNodes, error) {
	if !filepath.IsAbs(scope.RuntimeHome) || scope.ConfigurationID == "" || len(scope.ConfigurationID) > 256 ||
		strings.ContainsFunc(scope.ConfigurationID, unicode.IsControl) {
		return SavedNodes{}, fs.ErrInvalid
	}
	raw, err := config.UnmarshalManagedConfig(input)
	if err != nil {
		return SavedNodes{}, err
	}
	view := SavedNodes{StoreSelected: raw.Profile.StoreSelected, Nodes: savedProxyNames(raw.Proxy),
		Groups: make([]SavedGroup, 0, len(raw.ProxyGroup)), Providers: make([]SavedProvider, 0, len(raw.ProxyProvider))}
	view.RuleProviders = make([]string, 0, len(raw.RuleProvider))
	for name := range raw.RuleProvider {
		if name != "" {
			view.RuleProviders = append(view.RuleProviders, name)
		}
	}
	sort.Strings(view.RuleProviders)
	memberTypes := savedMemberTypes(raw)
	names := make([]string, 0, len(raw.ProxyProvider))
	for name := range raw.ProxyProvider {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, group := range raw.ProxyGroup {
		name := textField(group, "name")
		if name == "" {
			continue
		}
		fields, valid := providerFields(group)
		sources := savedStrings(fields["use"])
		if fields["include-all"] == true || fields["include-all-providers"] == true {
			sources = names
		}
		groupType := textField(group, "type")
		members := savedStrings(fields["proxies"])
		selectable := []string{}
		if view.StoreSelected && groupType == "select" && valid {
			selectable = selectableSavedMembers(name, members, memberTypes, fields)
		}
		view.Groups = append(view.Groups, SavedGroup{Name: name, Type: groupType,
			Members: members, SelectableMembers: selectable, Providers: sources})
	}
	for _, name := range names {
		decl := raw.ProxyProvider[name]
		rows, err := savedProviderRows(scope, name, decl)
		state := "available"
		if errors.Is(err, fs.ErrNotExist) {
			state = "missing"
		} else if err != nil {
			state = "unavailable"
		}
		view.Providers = append(view.Providers, SavedProvider{Name: name, State: state, Nodes: savedProxyNames(rows)})
	}
	return view, nil
}

// Match the adapter type strings used by the runtime's group exclusion.
func savedMemberTypes(raw *config.RawConfig) map[string]string {
	types := map[string]string{
		"DIRECT": "Direct", "REJECT": "Reject", "REJECT-DROP": "RejectDrop",
		"COMPATIBLE": "Compatible", "PASS": "Pass", "PASS-RULE": "PassRule",
	}
	for _, proxy := range raw.Proxy {
		name := textField(proxy, "name")
		switch declared := textField(proxy, "type"); declared {
		case "ss":
			types[name] = "Shadowsocks"
		case "ssr":
			types[name] = "ShadowsocksR"
		case "gost-relay":
			types[name] = "GostRelay"
		case "socks5", "http", "vmess", "vless", "snell", "trojan", "hysteria", "hysteria2",
			"wireguard", "tuic", "shadowquic", "direct", "dns", "reject", "rematch",
			"ssh", "mieru", "anytls", "sudoku", "masque", "trusttunnel", "openvpn", "tailscale", "zerotier", "easytier":
			types[name] = declared
		default:
			types[name] = ""
		}
	}
	for _, group := range raw.ProxyGroup {
		name := textField(group, "name")
		switch declared := textField(group, "type"); declared {
		case "select":
			types[name] = "Selector"
		case "url-test":
			types[name] = "URLTest"
		case "load-balance":
			types[name] = "LoadBalance"
		case "fallback", "relay":
			types[name] = declared
		default:
			types[name] = ""
		}
	}
	return types
}

func selectableSavedMembers(group string, members []string, memberTypes map[string]string, fields map[string]any) []string {
	selectable := []string{}
	var excludes []*regexp2.Regexp
	if value := textField(fields, "exclude-filter"); value != "" {
		for _, pattern := range strings.Split(value, "`") {
			filter, err := regexp2.Compile(pattern, regexp2.None)
			if err != nil {
				return selectable
			}
			filter.MatchTimeout = 25 * time.Millisecond
			excludes = append(excludes, filter)
		}
	}
	excludedTypes := strings.Split(textField(fields, "exclude-type"), "|")
memberLoop:
	for _, member := range members {
		kind, known := memberTypes[member]
		if member == group || !known {
			continue
		}
		for _, excludedType := range excludedTypes {
			if excludedType != "" && (kind == "" || strings.EqualFold(kind, excludedType)) {
				continue memberLoop
			}
		}
		for _, exclude := range excludes {
			if matches, err := exclude.MatchString(member); matches || err != nil {
				continue memberLoop
			}
		}
		selectable = append(selectable, member)
	}
	return selectable
}

func savedProxyNames(rows []map[string]any) []string {
	names := make([]string, 0, len(rows))
	for _, row := range rows {
		if name, ok := row["name"].(string); ok && name != "" {
			names = append(names, name)
		}
	}
	return names
}

func savedStrings(value any) []string {
	items, _ := value.([]any)
	result := make([]string, 0, len(items))
	for _, item := range items {
		if name, ok := item.(string); ok && name != "" {
			result = append(result, name)
		}
	}
	return result
}

func savedProviderRows(scope MaterialScope, name string, declaration map[string]any) ([]map[string]any, error) {
	fields, valid := providerFields(declaration)
	if !valid {
		return nil, fs.ErrInvalid
	}
	var body []byte
	var err error
	switch textField(fields, "type") {
	case "inline":
		payload, _ := fields["payload"].([]any)
		rows := make([]map[string]any, 0, len(payload))
		for _, item := range payload {
			if row, ok := item.(map[string]any); ok {
				rows = append(rows, row)
			}
		}
		return rows, nil
	case "file":
		name := strings.TrimPrefix(textField(fields, "path"), "./")
		body, err = readMaterialReference(scope, name, 32<<20)
	case "http":
		body, err = readSavedProxyCache(scope, name, declaration)
	default:
		return nil, fs.ErrInvalid
	}
	if err != nil {
		return nil, err
	}
	return provider.DecodeProxyList(body, textField(fields, "age-secret-key"), true)
}

func readSavedProxyCache(scope MaterialScope, name string, declaration map[string]any) ([]byte, error) {
	directory, err := ProxyProviderCacheDirectory(scope.ConfigurationID, name, declaration)
	if err != nil {
		return nil, err
	}
	home, err := os.OpenRoot(scope.RuntimeHome)
	if err != nil {
		return nil, err
	}
	defer home.Close()
	path := filepath.Join(directory, "resource")
	info, err := home.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fs.ErrInvalid
	}
	file, err := home.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	current, err := file.Stat()
	if err != nil || !os.SameFile(info, current) {
		return nil, fs.ErrInvalid
	}
	return resource.ReadManagedCacheBody(file)
}
