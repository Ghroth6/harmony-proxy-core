package dns

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"

	"github.com/metacubex/mihomo/common/sockopt"
	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"

	D "github.com/miekg/dns"
)

var (
	serverMu sync.Mutex
	address  string
	server   *Server

	dnsDefaultTTL uint32 = 600
)

type Server struct {
	serviceMu sync.RWMutex
	service   resolver.Service
	context   context.Context
	cancel    context.CancelFunc
	tcpServer *dnsSocket
	udpServer *dnsSocket
}

type serverHandler struct {
	*Server
	isUDP bool
}

func (s serverHandler) ServeDNS(w D.ResponseWriter, r *D.Msg) {
	s.serviceMu.RLock()
	service := s.service
	s.serviceMu.RUnlock()
	msg, err := service.ServeMsg(s.context, r)
	if err != nil {
		m := new(D.Msg)
		m.SetRcode(r, D.RcodeServerFailure)
		_ = w.WriteMsg(m)
		return
	}
	if s.isUDP {
		// Honor the client's UDP size, including the default without OPT.
		msg.Truncate(resolver.RequestUDPSize(r))
	}
	msg.Compress = true
	_ = w.WriteMsg(msg)
}

func (s *Server) UDPHandler() D.Handler {
	return serverHandler{Server: s, isUDP: true}
}

func (s *Server) TCPHandler() D.Handler {
	return serverHandler{Server: s, isUDP: false}
}

func (s *Server) SetService(service resolver.Service) {
	s.serviceMu.Lock()
	defer s.serviceMu.Unlock()
	s.service = service
}

func ReCreateServer(addr string, lc C.InboundListenConfig, service resolver.Service) {
	if err := reCreateServer(addr, lc, service, false); err != nil {
		log.Errorln("DNS server cleanup error: %s", err.Error())
	}
}

// ReCreateCheckedServer requires both socket acquisitions for mobile runtime
// readiness. A failed acquisition is observable through ListenerReady.
func ReCreateCheckedServer(addr string, lc C.InboundListenConfig, service resolver.Service) error {
	return reCreateServer(addr, lc, service, true)
}

// CloseMobileServer releases both listeners immediately and joins all admitted
// handlers. The caller owns the observation deadline and retains this cleanup
// job if a handler takes longer.
func CloseMobileServer() error {
	serverMu.Lock()
	old := server
	server, address = nil, ""
	serverMu.Unlock()
	if old == nil {
		return nil
	}
	old.cancel()
	tcp := make(chan error, 1)
	go func() { tcp <- old.tcpServer.closeMobile() }()
	udp := old.udpServer.closeMobile()
	return errors.Join(<-tcp, udp)
}

func (s *dnsSocket) closeMobile() error {
	if s == nil {
		return nil
	}
	// Shutdown alone can keep the UDP port until its last handler returns.
	// Close the raw listener first, preserving errors that Shutdown discards.
	var err error
	if s.server.Listener != nil {
		err = s.server.Listener.Close()
	} else {
		err = s.server.PacketConn.Close()
	}
	if errors.Is(err, net.ErrClosed) {
		err = nil
	}
	// Shutdown also interrupts reads on accepted TCP connections. Its return
	// confirms that the serving loop has joined handlers for this socket.
	return errors.Join(err, s.close(context.Background()))
}

func reCreateServer(addr string, lc C.InboundListenConfig, service resolver.Service, requireBoth bool) error {
	serverMu.Lock()
	defer serverMu.Unlock()
	if addr != "" && addr == address && service != nil && server.usable(requireBoth) {
		server.SetService(service)
		return nil
	}
	if server != nil {
		err := server.close()
		server, address = nil, ""
		if err != nil {
			return err
		}
	}
	if addr == "" || lc == nil || service == nil {
		return nil
	}
	_, port, err := net.SplitHostPort(addr)
	if port == "0" || port == "" || err != nil {
		log.Errorln("Invalid DNS listen address")
		return nil
	}
	packet, err := lc.ListenPacket(context.Background(), "udp", addr)
	if err != nil {
		log.Errorln("Start DNS server(UDP) error: %s", err.Error())
		if requireBoth {
			return nil
		}
	}
	tcp, err := lc.Listen(context.Background(), "tcp", addr)
	if err != nil {
		log.Errorln("Start DNS server(TCP) error: %s", err.Error())
		if requireBoth {
			return packet.Close()
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	next := &Server{service: service, context: ctx, cancel: cancel}
	var cleanup error
	if packet != nil {
		if err = sockopt.UDPReuseaddr(packet); err != nil {
			log.Warnln("Failed to Reuse UDP Address: %s", err.Error())
		}
		next.udpServer, err = startDNSSocket(&D.Server{Addr: addr, PacketConn: packet, Handler: next.UDPHandler()})
		if err != nil {
			cleanup = packet.Close()
			if requireBoth {
				cancel()
				return errors.Join(cleanup, tcp.Close())
			}
		}
	}
	if tcp != nil {
		next.tcpServer, err = startDNSSocket(&D.Server{Addr: addr, Listener: tcp, Handler: next.TCPHandler()})
		if err != nil {
			cleanup = errors.Join(cleanup, tcp.Close())
			if requireBoth {
				return errors.Join(cleanup, next.close())
			}
		}
	}
	if !next.usable(requireBoth) {
		return errors.Join(cleanup, next.close())
	}
	server, address = next, addr
	log.Infoln("DNS server listening at %s (UDP: %t, TCP: %t)", addr, server.udpServer.active(), server.tcpServer.active())
	return cleanup
}

func ListenerReady(addr string) bool {
	serverMu.Lock()
	defer serverMu.Unlock()
	return addr == address && (addr == "" || server.usable(true))
}

func (s *Server) usable(requireBoth bool) bool {
	if s == nil {
		return false
	}
	if requireBoth {
		return s.tcpServer.active() && s.udpServer.active()
	}
	return s.tcpServer.active() || s.udpServer.active()
}

func (s *Server) close() error {
	s.cancel()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return errors.Join(s.tcpServer.close(ctx), s.udpServer.close(ctx))
}

type dnsSocket struct {
	server *D.Server
	done   chan struct{}
}

func startDNSSocket(server *D.Server) (*dnsSocket, error) {
	socket := &dnsSocket{server: server, done: make(chan struct{})}
	ready := make(chan struct{})
	settled := make(chan error, 1)
	server.NotifyStartedFunc = func() { close(ready) }
	go func() {
		err := server.ActivateAndServe()
		if err != nil && !errors.Is(err, net.ErrClosed) {
			log.Errorln("DNS server error: %s", err.Error())
		}
		close(socket.done)
		settled <- err
	}()
	select {
	case <-ready:
		return socket, nil
	case err := <-settled:
		return nil, err
	}
}

func (s *dnsSocket) active() bool {
	if s == nil {
		return false
	}
	select {
	case <-s.done:
		return false
	default:
		return true
	}
}

func (s *dnsSocket) close(ctx context.Context) error {
	if !s.active() {
		return nil
	}
	return s.server.ShutdownContext(ctx)
}
