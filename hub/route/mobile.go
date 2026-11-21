package route

import (
	"context"
	"errors"
	"net"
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
}

func BindMobileController(cfg *config.Config, home string,
	withRun func(func()) bool, selectNode func(string, string) string,
) (*MobileController, error) {
	addresses := cfg.Controller
	if addresses.ExternalController == "" && addresses.ExternalControllerTLS == "" {
		return nil, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	panel := newMobilePanel(addresses.ExternalUIURL, home)
	c := &MobileController{cancel: cancel, panel: panel}
	c.server = &http.Server{
		Handler:           mobileRouter(addresses, panel, withRun, selectNode),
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
	return c, nil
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

func (c *MobileController) Close() error {
	if c == nil {
		return nil
	}
	c.cancel()
	err := c.server.Close()
	// Serve may still be waiting to register a reserved listener.
	for _, listener := range c.listeners {
		if closeErr := listener.Close(); closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
			err = errors.Join(err, closeErr)
		}
	}
	c.panel.stop()
	return err
}

func mobileRouter(cfg *config.Controller, panel *mobilePanel,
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
		r.Get("/configs", getConfigs)
		r.Get("/rules", getRules)
		r.Get("/logs", getLogs)
		r.Get("/traffic", traffic)
		r.Get("/memory", memory)
		r.Get("/group", getGroups)
		r.With(parseProxyName, findProxyByName).Get("/group/{name}", getGroup)
		r.Get("/proxies", getProxies)
		r.With(parseProxyName, findProxyByName).Get("/proxies/{name}", getProxy)
		r.Put("/proxies/{name}", mobileSelect(withRun, selectNode))
		r.Get("/providers/proxies", getProviders)
		r.With(parseProviderName, findProviderByName).Get("/providers/proxies/{providerName}", getProvider)
		r.Get("/providers/rules", getRuleProviders)
		r.Get("/connections", getConnections)
		r.Delete("/connections", mobileMutation(withRun, closeAllConnections))
		r.Delete("/connections/{id}", mobileMutation(withRun, closeConnection))
		r.Post("/cache/fakeip/flush", mobileMutation(withRun, flushFakeIPPool))
		r.Post("/cache/dns/flush", mobileMutation(withRun, flushDnsCache))
		r.Post("/upgrade/ui", panel.update)
	})
	return router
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
