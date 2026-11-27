package route

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/chi/render"
	"github.com/metacubex/http"
	clashHTTP "github.com/metacubex/mihomo/component/http"
	"github.com/metacubex/mihomo/listener/inner"
)

const (
	panelArchiveLimit = 16 << 20
	panelContentLimit = 64 << 20
	panelEntryLimit   = 4096
)

var errPanelArchive = errors.New("invalid controller panel archive")

type panelFiles struct {
	assets map[string][]byte
}

type mobilePanel struct {
	url   string
	cache string
	files atomic.Pointer[panelFiles]
	mu    sync.Mutex
	dead  bool
}

func newMobilePanel(address, home string) *mobilePanel {
	m := &mobilePanel{url: address, cache: filepath.Join(home, "controller-panel.archive")}
	f, err := os.Open(m.cache)
	if err != nil {
		return m
	}
	defer f.Close()
	hash := sha256.Sum256([]byte(address))
	limit := int64(panelArchiveLimit + len(hash))
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err == nil && int64(len(data)) <= limit && len(data) > len(hash) && bytes.Equal(data[:len(hash)], hash[:]) {
		if files, err := readPanelArchive(data[len(hash):]); err == nil {
			m.files.Store(files)
		}
	}
	return m
}

func (m *mobilePanel) stop() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.dead = true
}

func (m *mobilePanel) serve(w http.ResponseWriter, r *http.Request) {
	files := m.files.Load()
	name := strings.TrimPrefix(r.URL.Path, "/ui/")
	if name == "" {
		name = "index.html"
	}
	if files != nil && fs.ValidPath(name) {
		if data, found := files.assets[name]; found {
			w.Header().Set("X-Content-Type-Options", "nosniff")
			http.ServeContent(w, r, path.Base(name), time.Time{}, bytes.NewReader(data))
			return
		}
	}
	http.NotFound(w, r)
}

func (m *mobilePanel) update(w http.ResponseWriter, r *http.Request) {
	if err := m.acquire(r.Context()); err != nil {
		render.Status(r, http.StatusBadGateway)
		render.JSON(w, r, newError("CONTROLLER_PANEL_ACQUISITION_FAILED"))
		return
	}
	render.JSON(w, r, render.M{"status": "ok"})
}

func (m *mobilePanel) acquire(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.dead || ctx.Err() != nil {
		return context.Canceled
	}
	target, err := url.Parse(m.url)
	if err != nil || !panelURLAllowed(target) {
		return errPanelArchive
	}
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	policy := clashHTTP.WithTransferPolicy(func(next *http.Request, via []*http.Request) error {
		if len(via) > 5 || !panelURLAllowed(next.URL) ||
			(via[len(via)-1].URL.Scheme == "https" && next.URL.Scheme != "https") {
			return errPanelArchive
		}
		return nil
	}, nil)
	response, err := clashHTTP.HttpRequest(ctx, target.String(), http.MethodGet, nil, nil,
		policy, clashHTTP.WithDialer(panelDialer{}))
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode/100 != 2 {
		return errPanelArchive
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, panelArchiveLimit+1))
	if err != nil || len(data) > panelArchiveLimit {
		return errPanelArchive
	}
	files, err := readPanelArchive(data)
	if err != nil || ctx.Err() != nil {
		return errPanelArchive
	}
	if err := m.publish(data); err != nil {
		return err
	}
	m.files.Store(files)
	return nil
}

func panelURLAllowed(address *url.URL) bool {
	if address == nil || address.Hostname() == "" || address.User != nil || address.Fragment != "" {
		return false
	}
	if address.Scheme == "https" {
		return true
	}
	ip, err := netip.ParseAddr(address.Hostname())
	return address.Scheme == "http" && err == nil && ip.IsLoopback()
}

type panelDialer struct{}

func (panelDialer) DialContext(ctx context.Context, _, address string) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return inner.HandleTcp(inner.GetTunnel(), address, "")
}

func (panelDialer) ListenPacket(context.Context, string, string, netip.AddrPort) (net.PacketConn, error) {
	return nil, errors.ErrUnsupported
}

func (m *mobilePanel) publish(data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(m.cache), ".controller-panel-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	hash := sha256.Sum256([]byte(m.url))
	_, headerErr := f.Write(hash[:])
	_, bodyErr := f.Write(data)
	if err := errors.Join(headerErr, bodyErr, f.Sync(), f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), m.cache)
}

func readPanelArchive(data []byte) (*panelFiles, error) {
	files := make(map[string][]byte)
	limit, entries := int64(panelContentLimit), 0
	add := func(name string, source io.Reader, size int64) error {
		name = strings.TrimPrefix(name, "./")
		entries++
		if entries > panelEntryLimit || !fs.ValidPath(name) || strings.ContainsAny(name, "\\:") || size < 0 || size > limit {
			return errPanelArchive
		}
		if _, exists := files[name]; exists {
			return errPanelArchive
		}
		content, err := io.ReadAll(io.LimitReader(source, size+1))
		if err != nil || int64(len(content)) != size {
			return errPanelArchive
		}
		files[name] = content
		limit -= size
		return nil
	}
	if bytes.HasPrefix(data, []byte{'P', 'K', 3, 4}) {
		r, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
		if err != nil || len(r.File) > panelEntryLimit {
			return nil, errPanelArchive
		}
		for _, entry := range r.File {
			if entry.FileInfo().IsDir() {
				continue
			}
			if !entry.Mode().IsRegular() || entry.UncompressedSize64 > panelContentLimit {
				return nil, errPanelArchive
			}
			rc, err := entry.Open()
			if err != nil {
				return nil, err
			}
			err = errors.Join(add(entry.Name, rc, int64(entry.UncompressedSize64)), rc.Close())
			if err != nil {
				return nil, err
			}
		}
	} else {
		reader, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			return nil, errPanelArchive
		}
		defer reader.Close()
		decoded := &io.LimitedReader{R: reader, N: panelContentLimit + (4 << 20)}
		t := tar.NewReader(decoded)
		for index := 0; ; index++ {
			entry, err := t.Next()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil || index >= panelEntryLimit {
				return nil, errPanelArchive
			}
			if entry.Typeflag == tar.TypeDir {
				continue
			}
			if entry.Typeflag != tar.TypeReg {
				return nil, errPanelArchive
			}
			if err = add(entry.Name, t, entry.Size); err != nil {
				return nil, err
			}
		}
		if _, err := io.Copy(io.Discard, decoded); err != nil || decoded.N == 0 {
			return nil, errPanelArchive
		}
	}
	if len(files["index.html"]) != 0 {
		return &panelFiles{assets: files}, nil
	}
	var root string
	for name := range files {
		dir, leaf, hasDir := strings.Cut(name, "/")
		if hasDir && leaf == "index.html" {
			if root != "" {
				return nil, errPanelArchive
			}
			root = dir + "/"
		}
	}
	if root == "" || len(files[root+"index.html"]) == 0 {
		return nil, errPanelArchive
	}
	nested := make(map[string][]byte)
	for name, data := range files {
		if asset, inRoot := strings.CutPrefix(name, root); inRoot {
			nested[asset] = data
		}
	}
	return &panelFiles{assets: nested}, nil
}
