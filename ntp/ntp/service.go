package ntp

import (
	"context"
	"net"
	"sync"
	"time"

	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/component/dialer"
	"github.com/metacubex/mihomo/component/proxydialer"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"
	mihomoNtp "github.com/metacubex/mihomo/ntp"

	M "github.com/metacubex/sing/common/metadata"
	"github.com/metacubex/sing/common/ntp"
)

var globalSrv *Service
var globalMu sync.Mutex

type Service struct {
	server         M.Socksaddr
	dialer         proxydialer.SingDialer
	ticker         *time.Ticker
	ctx            context.Context
	cancel         context.CancelFunc
	syncSystemTime bool
	done           func()
}

func ReCreateNTPService(server string, interval time.Duration, dialerProxy string, tunnel C.Tunnel, syncSystemTime bool) {
	globalMu.Lock()
	defer globalMu.Unlock()
	if globalSrv != nil {
		globalSrv.Stop()
	}
	if server == "" || interval <= 0 {
		return
	}
	parent := context.Background()
	var done func()
	if run, ok := tunnel.(C.RunWork); ok {
		var admitted bool
		parent, done, admitted = run.BeginWork()
		if !admitted {
			return
		}
	}
	ctx, cancel := context.WithCancel(parent)
	var cDialer C.Dialer = dialer.NewDialer()
	if dialerProxy != "" {
		cDialer = proxydialer.NewByName(dialerProxy, tunnel)
	}
	var exchangeDialer proxydialer.SingDialer = proxydialer.NewSingDialer(cDialer)
	if done != nil {
		exchangeDialer = runDialer{exchangeDialer}
	}
	globalSrv = &Service{
		server:         M.ParseSocksaddr(server),
		dialer:         exchangeDialer,
		ticker:         time.NewTicker(interval * time.Minute),
		ctx:            ctx,
		cancel:         cancel,
		syncSystemTime: syncSystemTime,
		done:           done,
	}
	globalSrv.Start()
}

// The upstream exchange applies a read deadline after dialing. Tie that I/O
// to the run as well, so stopping does not wait for the peer or its deadline.
type runDialer struct{ proxydialer.SingDialer }

func (d runDialer) DialContext(ctx context.Context, network string, address M.Socksaddr) (net.Conn, error) {
	conn, err := d.SingDialer.DialContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	return &runConn{conn, N.SetupContextForConn(ctx, conn)}, nil
}

type runConn struct {
	net.Conn
	finish func(*error)
}

func (c *runConn) Close() error {
	c.finish(nil)
	return c.Conn.Close()
}

func (srv *Service) Start() {
	log.Infoln("NTP service start, sync system time is %t", srv.syncSystemTime)
	go srv.loopUpdate()
}

func (srv *Service) Stop() {
	log.Infoln("NTP service stop")
	srv.cancel()
}

func (srv *Service) update() error {
	var response *ntp.Response
	var err error
	for i := 0; i < 3; i++ {
		response, err = ntp.Exchange(srv.ctx, srv.dialer, srv.server)
		if srv.ctx.Err() != nil {
			return nil
		}
		if err != nil {
			continue
		}
		offset := response.ClockOffset
		if offset > time.Duration(0) {
			log.Infoln("System clock is ahead of NTP time by %s", offset)
		} else if offset < time.Duration(0) {
			log.Infoln("System clock is behind NTP time by %s", -offset)
		}
		mihomoNtp.SetOffset(offset)
		if srv.syncSystemTime {
			timeNow := response.Time
			syncErr := setSystemTime(timeNow)
			if syncErr == nil {
				log.Infoln("Sync system time success: %s", timeNow.Local().Format(ntp.TimeLayout))
			} else {
				log.Errorln("Write time to system: %s", syncErr)
				srv.syncSystemTime = false
			}
		}
		return nil
	}
	return err
}

func (srv *Service) loopUpdate() {
	if srv.done != nil {
		defer srv.done()
	}
	defer mihomoNtp.SetOffset(0)
	defer srv.ticker.Stop()
	for {
		err := srv.update()
		if err != nil {
			log.Warnln("Sync time failed: %s", err)
		}
		select {
		case <-srv.ctx.Done():
			return
		case <-srv.ticker.C:
		}
	}
}
