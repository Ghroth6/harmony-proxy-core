//go:build with_gvisor

package vpntun

// RunIdentity binds a command to the exact active configuration graph.
type RunIdentity struct {
	Generation      uint64 `json:"generation"`
	ProfileRevision uint64 `json:"profileRevision"`
	ConfigurationID string `json:"configurationId"`
}

// The caller holds e.mu.
func (e *Engine) currentRun(identity RunIdentity) bool {
	activation := e.startup.Load()
	return identity.Generation != 0 && identity.Generation == e.last.Generation &&
		identity.ProfileRevision == e.profileRevision && identity.ConfigurationID != "" &&
		e.nodeGraph != nil && identity.ConfigurationID == e.nodeGraph.configurationID &&
		e.last.State == "running" && activation != nil && activation.state.Load() == startCommitted &&
		(e.transport == nil || e.transport.Err() == nil)
}
