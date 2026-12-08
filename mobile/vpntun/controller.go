//go:build with_gvisor

package vpntun

import (
	"errors"

	"github.com/metacubex/mihomo/adapter/outboundgroup"
	"github.com/metacubex/mihomo/config"
	"github.com/metacubex/mihomo/hub/route"
)

func (e *Engine) bindController(cfg *config.Config, generation, revision uint64) error {
	withRun := func(action func()) bool {
		e.mu.Lock()
		defer e.mu.Unlock()
		attempt := e.startup.Load()
		if e.last.Generation != generation || e.profileRevision != revision || e.last.State != "running" ||
			attempt == nil || attempt.state.Load() != startCommitted || (e.transport != nil && e.transport.Err() != nil) {
			return false
		}
		action()
		return true
	}
	control, err := route.BindMobileController(cfg, e.home, withRun, e.selectControllerNode)
	if err == nil {
		e.controller = control
		e.startup.Load().controller.Store(control)
	}
	return err
}

func (e *Engine) closeController() {
	e.closeErr = errors.Join(e.closeErr, e.controller.Close())
	e.controller = nil
}

func (e *Engine) selectControllerNode(name, member string) string {
	graph := e.nodeGraph
	if graph == nil || graph.configurationID == "" {
		return "NODES_RUN_CHANGED"
	}
	proxy := graph.config.Proxies[name]
	if proxy == nil || !visibleGroup(proxy) {
		return "NODES_GROUP_NOT_SELECTABLE"
	}
	selector, ok := proxy.Adapter().(*outboundgroup.Selector)
	if !ok {
		return "NODES_GROUP_NOT_SELECTABLE"
	}
	var result NodeReply
	e.selectNode(graph, NodeRequest{Group: name, Member: member, Revision: snapshotGroup(proxy, selector).Revision}, &result)
	if result.Code == "" && result.Persistence == "failed" {
		return "NODES_PERSISTENCE_FAILED"
	}
	if result.Code == "" && result.CloseFailed > 0 {
		return "NODES_CONNECTION_CLOSE_FAILED"
	}
	return result.Code
}
