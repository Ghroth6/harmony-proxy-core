//go:build with_gvisor

package vpntun

import (
	"context"
	"path/filepath"

	"github.com/metacubex/mihomo/config"
	"github.com/metacubex/mihomo/mobile/georesource"
	"github.com/metacubex/mihomo/mobile/profile"
)

type runGeoResources struct {
	generation uint64
	cancel     context.CancelFunc
	scope      *georesource.Scope
}

type GeoAdoptRequest struct {
	Action          string           `json:"action,omitempty"`
	Generation      uint64           `json:"generation"`
	ProfileRevision uint64           `json:"profileRevision"`
	ConfigurationID string           `json:"configurationId"`
	Kind            georesource.Kind `json:"kind"`
	Digest          string           `json:"digest"`
}

func (e *Engine) installGeoResources(generation uint64, configurationID string, raw *config.RawConfig) error {
	ctx, cancel := context.WithCancel(context.Background())
	settings := profile.GeoSettings(raw)
	settings.Owner = configurationID
	scope, err := georesource.NewScope(ctx, filepath.Join(e.home, "geo-resources"), settings)
	if err != nil {
		cancel()
		return err
	}
	e.geoResources.Store(&runGeoResources{generation: generation, cancel: cancel, scope: scope})
	if e.startup.Load().state.Load() == startCancelled {
		cancel()
	}
	raw.MobileGeo, raw.MobileGeoInactive = georesource.Parser(scope, raw.GeodataMode), georesource.Parser(nil, raw.GeodataMode)
	return nil
}

func (e *Engine) releaseGeoResources() error {
	if resources := e.geoResources.Swap(nil); resources != nil {
		resources.cancel()
		return resources.scope.Close()
	}
	return nil
}

func geoRuntimeCode(err error, fallback string) string {
	if code := georesource.RuntimeCode(err); code != "" {
		return code
	}
	return fallback
}

func (e *Engine) AdoptGeo(request GeoAdoptRequest) georesource.Adoption {
	e.mu.Lock()
	defer e.mu.Unlock()
	resources := e.geoResources.Load()
	activation := e.startup.Load()
	if request.Generation == 0 || request.Generation != e.last.Generation || request.ProfileRevision != e.profileRevision ||
		request.ConfigurationID == "" || e.nodeGraph == nil || request.ConfigurationID != e.nodeGraph.configurationID ||
		e.last.State != "running" || resources == nil || activation == nil || activation.state.Load() != startCommitted ||
		(e.transport != nil && e.transport.Err() != nil) {
		return georesource.Adoption{State: "failed", Code: "GEO_RUN_CHANGED"}
	}
	switch request.Action {
	case "":
		return resources.scope.Adopt(request.Kind, request.Digest)
	case "restore":
		return resources.scope.Restore(request.Kind, request.Digest)
	default:
		return georesource.Adoption{State: "failed", Code: georesource.ErrSource.Error()}
	}
}
