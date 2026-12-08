package profile

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"unicode"

	"github.com/metacubex/mihomo/config"
	zt "github.com/metacubex/zerotier-go"
)

// MaterialScope locates references explicitly saved for one configuration.
// RuntimeHome comes from app-private storage owned by the runtime process.
type MaterialScope struct {
	RuntimeHome     string `json:"runtimeHome"`
	ConfigurationID string `json:"configurationId"`
}

// BindZeroTierPlanets takes a read-only snapshot of explicit planet references
// before parsing. Preparation and runtime use the same ownership and path
// rules. The imported planet is the trust anchor for the independent world.
func BindZeroTierPlanets(raw *config.RawConfig, scope MaterialScope) string {
	planets := make(map[string][]byte)
	for _, proxy := range raw.Proxy {
		if proxy["type"] != "zerotier" {
			continue
		}
		fields, valid := outboundFields(proxy)
		if !valid {
			return "PROFILE_ADAPTER_DEFERRED"
		}
		network, _ := fields["network"].(string)
		id, err := zt.ParseNetworkID(network)
		if err != nil {
			return "PROFILE_ZEROTIER_NETWORK_INVALID"
		}
		// The fixed public IPv6 ad-hoc format encodes an allowed port range.
		if zt.IsAdHocNetworkID(id) && (id&0xffffff != 0 || uint16(id>>40) > uint16(id>>24)) {
			return "PROFILE_ADAPTER_DEFERRED"
		}
		fallback := fields["tcp-fallback-mode"]
		if fallback != nil && fallback != "" && fallback != "disable" {
			return "PROFILE_ZEROTIER_TRANSPORT_DEFERRED"
		}
		planet, _ := fields["planet"].(string)
		switch {
		case fields["planet"] == nil || fields["planet"] == "":
			return "PROFILE_ZEROTIER_PLANET_REQUIRED"
		case !validReferencePath(planet):
			return "PROFILE_ZEROTIER_PLANET_INVALID"
		}
		data, loaded := planets[planet]
		if !loaded {
			data, err = readMaterialReference(scope, planet, 8*1024) // four roots with at most 32 endpoints each
			if err != nil {
				return "PROFILE_ZEROTIER_PLANET_UNAVAILABLE"
			}
			world, err := zt.ParsePlanet(data)
			if err != nil || world.ID == zt.WorldIDearth {
				return "PROFILE_ZEROTIER_PLANET_INVALID"
			}
			planets[planet] = data
		}
		for field := range proxy {
			if normalized := strings.ToLower(strings.ReplaceAll(field, "_", "-")); normalized == "tcp-fallback-mode" || normalized == "state-dir" {
				delete(proxy, field)
			}
		}
		proxy["tcp-fallback-mode"] = "disable"
		// The fixed library can load a cached planet for the same world ID.
		// Scope persistent state to the configuration, outbound and imported
		// bytes so a changed anchor never adopts another instance's cache.
		owner := sha256.Sum256([]byte(scope.ConfigurationID))
		name, _ := fields["name"].(string)
		instance := sha256.Sum256([]byte(name))
		anchor := sha256.Sum256(data)
		proxy["state-dir"] = filepath.Join("zerotier", "profiles",
			hex.EncodeToString(owner[:]), hex.EncodeToString(instance[:]), hex.EncodeToString(anchor[:]))
	}
	if len(planets) > 0 {
		raw.MobileZeroTierPlanet = func(name string) ([]byte, error) {
			if data, ok := planets[name]; ok {
				return data, nil
			}
			return nil, fs.ErrNotExist
		}
	}
	return ""
}

func outboundFields(proxy map[string]any) (map[string]any, bool) {
	fields := make(map[string]any, len(proxy))
	for key, value := range proxy {
		field := strings.ToLower(strings.ReplaceAll(key, "_", "-"))
		if _, exists := fields[field]; exists {
			return nil, false
		}
		fields[field] = value
	}
	return fields, true
}

func validReferencePath(name string) bool {
	if len(name) > 4096 || name == "." || !fs.ValidPath(name) || !filepath.IsLocal(filepath.FromSlash(name)) ||
		strings.ContainsAny(name, `\<>:"|?*`) || strings.ContainsFunc(name, unicode.IsControl) {
		return false
	}
	for _, segment := range strings.Split(name, "/") {
		if strings.HasSuffix(segment, ".") || strings.HasSuffix(segment, " ") {
			return false
		}
	}
	return true
}

func readMaterialReference(scope MaterialScope, name string, maxBytes int64) ([]byte, error) {
	if !validReferencePath(name) || !filepath.IsAbs(scope.RuntimeHome) || scope.ConfigurationID == "" || len(scope.ConfigurationID) > 256 ||
		strings.ContainsFunc(scope.ConfigurationID, unicode.IsControl) {
		return nil, fs.ErrInvalid
	}
	home := filepath.Clean(scope.RuntimeHome)
	if info, err := os.Lstat(home); err != nil || !info.IsDir() {
		return nil, fs.ErrInvalid
	}
	root, err := os.OpenRoot(home)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	owner, err := filepath.Rel(home, ReferencedFileRoot(home, scope.ConfigurationID))
	if err != nil {
		return nil, err
	}
	ownerInfo, err := readMaterialDirectory(root, owner)
	if err != nil {
		return nil, err
	}
	references, err := root.OpenRoot(owner)
	if err != nil {
		return nil, err
	}
	defer references.Close()
	active, err := references.Stat(".")
	if err != nil || !os.SameFile(ownerInfo, active) {
		return nil, fs.ErrInvalid
	}
	relative := filepath.FromSlash(name)
	if _, err := readMaterialDirectory(references, filepath.Dir(relative)); err != nil {
		return nil, err
	}
	info, err := references.Lstat(relative)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fs.ErrInvalid
	}
	file, err := references.Open(relative)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	current, err := file.Stat()
	if err != nil || !os.SameFile(info, current) {
		return nil, fs.ErrInvalid
	}
	if current.Size() <= 0 || current.Size() > maxBytes {
		return nil, fs.ErrInvalid
	}
	data, err := io.ReadAll(io.LimitReader(file, maxBytes+1))
	if len(data) != int(current.Size()) {
		return nil, fs.ErrInvalid
	}
	return data, err
}

func readMaterialDirectory(root *os.Root, relative string) (fs.FileInfo, error) {
	current := "."
	var info fs.FileInfo
	for _, part := range strings.Split(filepath.ToSlash(relative), "/") {
		current = filepath.Join(current, part)
		var err error
		info, err = root.Lstat(current)
		if err != nil {
			return nil, err
		}
		if !info.IsDir() {
			return nil, fs.ErrInvalid
		}
	}
	return info, nil
}
