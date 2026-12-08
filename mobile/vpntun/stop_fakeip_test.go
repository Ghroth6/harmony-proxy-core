//go:build with_gvisor

package vpntun

import (
	"errors"
	"testing"

	"github.com/metacubex/mihomo/component/resolver"
)

type failedPoolSave struct {
	resolver.Enhancer
	err error
}

func (p *failedPoolSave) StoreFakePoolState() error { return p.err }
func TestFakeIPSaveFailureKeepsRunUnsettled(t *testing.T) {
	if FixtureHome(t) == "" {
		return
	}
	engine := startStopFixture(t, &stopDevice{make(chan struct{})}, "mode: rule\nrules: ['MATCH,DIRECT']\n")
	lease := engine.networkLease
	defer lease.Release()
	mapper := &failedPoolSave{err: errors.New("cache write failed")}
	resolver.DefaultHostMapper = mapper
	for i := 0; i < 2; i++ {
		if got := engine.Stop(1); got.State != "cleanup-failed" || got.Code != "VPN_FAKEIP_SAVE_PENDING" {
			t.Fatal(got)
		}
	}
	if got := engine.StartProxy(2, nil, ProxyOptions{}); got.Code != "VPN_RUN_BUSY" {
		t.Fatal(got)
	}
	mapper.err = nil
	if got := engine.Stop(1); got.State != "stopped" || got.Code != "" {
		t.Fatal(got)
	}
}
