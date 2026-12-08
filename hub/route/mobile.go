package route

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/metacubex/chi"
	"github.com/metacubex/chi/render"
	"github.com/metacubex/http"
	"github.com/metacubex/mihomo/component/ca"
	"github.com/metacubex/mihomo/component/ech"
	"github.com/metacubex/mihomo/config"
	"github.com/metacubex/mihomo/log"
	"github.com/metacubex/mihomo/ntp"
	"github.com/metacubex/tls"
)

// MobileController owns the configured management listeners for one profile
// revision. Bind reserves both addresses before the runtime publishes readiness.
type MobileController struct {
	server    *http.Server
	listeners []net.Listener
	cancel    context.CancelFunc
	panel     *mobilePanel
	work      mobileControllerWork
}

func BindMobileController(cfg *config.Config, home string,
	withRun func(func()) bool, selectNode func(string, string) string,
) (*MobileController, error) {
	addresses := cfg.Controller
	if addresses.ExternalController == "" && addresses.ExternalControllerTLS == "" && addresses.ExternalControllerUnix == "" {
		return nil, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	panel := newMobilePanel(addresses.ExternalUIURL, home)
	c := &MobileController{cancel: cancel, panel: panel}
	c.server = &http.Server{
		Handler:           mobileRouter(addresses, panel, &c.work, withRun, selectNode),
		BaseContext:       func(net.Listener) context.Context { return ctx },
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    32 * 1024,
	}
	for _, entry := range []struct {
		address  string
		isSecure bool
	}{
		{addresses.ExternalController, false},
		{addresses.ExternalControllerTLS, true},
	} {
		if entry.address == "" {
			continue
		}
		if err := c.bind(entry.address, entry.isSecure, cfg); err != nil {
			return nil, errors.Join(err, c.Close())
		}
	}
	if addresses.ExternalControllerUnix != "" {
		if addresses.ExternalControllerUnix != config.MobileUnixControllerSocket {
			return nil, errors.Join(errors.New("invalid private Unix controller path"), c.Close())
		}
		unix, err := listenMobileUnix(filepath.Join(home, config.MobileUnixControllerSocket))
		if err != nil {
			return nil, errors.Join(err, c.Close())
		}
		c.listeners = append(c.listeners, unix)
	}
	return c, nil
}

func listenMobileUnix(path string) (*net.UnixListener, error) {
	if existing, err := os.Lstat(path); err == nil {
		if existing.Mode()&os.ModeSocket == 0 {
			return nil, errors.New("private Unix controller path is occupied")
		}
		conn, err := net.DialTimeout("unix", path, 100*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return nil, errors.New("private Unix controller is already listening")
		}
		if !errors.Is(err, syscall.ECONNREFUSED) {
			return nil, err
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	l.SetUnlinkOnClose(true)
	if err := os.Chmod(path, 0o600); err != nil {
		return nil, errors.Join(err, l.Close())
	}
	return l, nil
}

func (c *MobileController) bind(address string, secure bool, cfg *config.Config) error {
	var settings *tls.Config
	if secure {
		load, err := ca.NewTLSKeyPairLoader(cfg.TLS.Certificate, cfg.TLS.PrivateKey)
		if err != nil {
			return err
		}
		settings = &tls.Config{Time: ntp.Now, NextProtos: []string{"http/1.1"},
			GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return load() },
			ClientAuth:     ca.ClientAuthTypeFromString(cfg.TLS.ClientAuthType),
		}
		if cfg.TLS.ClientAuthCert != "" && settings.ClientAuth == tls.NoClientCert {
			settings.ClientAuth = tls.RequireAndVerifyClientCert
		}
		if settings.ClientAuth == tls.VerifyClientCertIfGiven || settings.ClientAuth == tls.RequireAndVerifyClientCert {
			settings.ClientCAs, err = ca.LoadCertificates(cfg.TLS.ClientAuthCert)
			if err != nil {
				return err
			}
		}
		if cfg.TLS.EchKey != "" {
			if err := ech.LoadECHKey(cfg.TLS.EchKey, settings); err != nil {
				return err
			}
		}
	}
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return err
	}
	if settings != nil {
		listener = tls.NewListener(listener, settings)
	}
	c.listeners = append(c.listeners, listener)
	return nil
}

func (c *MobileController) Activate() {
	if c == nil {
		return
	}
	for _, listener := range c.listeners {
		go func(listener net.Listener) {
			if err := c.server.Serve(listener); err != nil &&
				!errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
				log.Warnln("Management listener ended: %s", err)
			}
		}(listener)
	}
}

// CloseListeners seals admission before panel or handler retirement can wait.
func (c *MobileController) CloseListeners() error {
	if c == nil {
		return nil
	}
	c.work.seal()
	c.cancel()
	err := c.server.Close()
	// Serve may still be waiting to register a reserved listener.
	for _, listener := range c.listeners {
		if closeErr := listener.Close(); closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
			err = errors.Join(err, closeErr)
		}
	}
	return err
}

func (c *MobileController) Close() error {
	if c == nil {
		return nil
	}
	err := c.CloseListeners()
	c.work.wait.Wait()
	c.panel.stop()
	return err
}

// These handlers can update provider, DNS or health state outside Engine.mu.
// Requests which use withRun have their own commit fence and must not join
// this group: Reload may already hold Engine.mu when it closes the controller.
type mobileControllerWork struct {
	mu     sync.Mutex
	closed bool
	wait   sync.WaitGroup
}

func (a *mobileControllerWork) seal() {
	a.mu.Lock()
	a.closed = true
	a.mu.Unlock()
}

func (a *mobileControllerWork) track(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		if a.closed {
			a.mu.Unlock()
			render.Status(r, http.StatusServiceUnavailable)
			render.JSON(w, r, newError("CONTROLLER_RUN_CHANGED"))
			return
		}
		a.wait.Add(1)
		a.mu.Unlock()
		defer a.wait.Done()
		next.ServeHTTP(w, r)
	})
}

func mobileRouter(cfg *config.Controller, panel *mobilePanel, work *mobileControllerWork,
	withRun func(func()) bool, selectNode func(string, string) string,
) http.Handler {
	router := chi.NewRouter()
	Cors{AllowOrigins: cfg.Cors.AllowOrigins, AllowPrivateNetwork: cfg.Cors.AllowPrivateNetwork}.Apply(router)
	router.Get("/ui", http.RedirectHandler("/ui/", http.StatusTemporaryRedirect).ServeHTTP)
	router.Get("/ui/*", panel.serve)
	router.Head("/ui/*", panel.serve)
	router.Group(func(r chi.Router) {
		if cfg.Secret != "" {
			r.Use(authentication(cfg.Secret))
		}
		r.Get("/", hello)
		r.Get("/version", version)
		r.With(work.track).Get("/configs", getConfigs)
		r.With(work.track).Get("/rules", getRules)
		r.Get("/logs", getLogs)
		r.Get("/traffic", traffic)
		r.Get("/memory", memory)
		r.With(work.track).Get("/group", getGroups)
		r.With(work.track, parseProxyName, findProxyByName).Get("/group/{name}", getGroup)
		r.With(work.track, parseProxyName, findProxyByName).Get("/group/{name}/delay", mobileGroupDelay)
		r.With(work.track).Get("/proxies", getProxies)
		r.With(work.track, parseProxyName, findProxyByName).Get("/proxies/{name}", getProxy)
		r.With(work.track, parseProxyName, findProxyByName).Get("/proxies/{name}/delay", getProxyDelay)
		r.Put("/proxies/{name}", mobileSelect(withRun, selectNode))
		r.With(parseProxyName).Delete("/proxies/{name}", mobileMutation(withRun, findProxyByName(http.HandlerFunc(mobileUnfixProxy)).ServeHTTP))
		r.Mount("/providers/proxies", work.track(proxyProviderRouter()))
		r.Mount("/providers/rules", work.track(ruleProviderRouter()))
		r.Mount("/dns", work.track(dnsRouter()))
		r.Mount("/storage", storageRouter(withRun))
		r.Get("/connections", getConnections)
		r.Delete("/connections", mobileMutation(withRun, closeAllConnections))
		r.Delete("/connections/{id}", mobileMutation(withRun, closeConnection))
		r.Post("/cache/fakeip/flush", mobileMutation(withRun, flushFakeIPPool))
		r.Post("/cache/dns/flush", mobileMutation(withRun, flushDnsCache))
		r.With(work.track).Post("/upgrade/ui", panel.update)
	})
	return router
}

func mobileGroupDelay(w http.ResponseWriter, r *http.Request) {
	groupDelay(w, r, false)
}

func mobileUnfixProxy(w http.ResponseWriter, r *http.Request) {
	unfixProxy(w, r, false)
}

func mobileMutation(withRun func(func()) bool, handler http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !withRun(func() { handler(w, r) }) {
			render.Status(r, http.StatusServiceUnavailable)
			render.JSON(w, r, newError("CONTROLLER_RUN_CHANGED"))
		}
	}
}

func mobileSelect(withRun func(func()) bool, selectNode func(string, string) string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		request := struct {
			Name string `json:"name"`
		}{}
		r.Body = http.MaxBytesReader(w, r.Body, 16384)
		if err := render.DecodeJSON(r.Body, &request); err != nil || request.Name == "" {
			render.Status(r, http.StatusBadRequest)
			render.JSON(w, r, ErrBadRequest)
			return
		}
		code := ""
		if !withRun(func() { code = selectNode(getEscapeParam(r, "name"), request.Name) }) {
			render.Status(r, http.StatusServiceUnavailable)
			render.JSON(w, r, newError("CONTROLLER_RUN_CHANGED"))
			return
		}
		if code != "" {
			render.Status(r, http.StatusConflict)
			render.JSON(w, r, newError(code))
			return
		}
		render.NoContent(w, r)
	}
}
