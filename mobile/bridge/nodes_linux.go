//go:build linux && ohos && with_gvisor

package bridge

import "github.com/metacubex/mihomo/mobile/vpntun"

func InstallFixedNodePreferences(store vpntun.NodePreferenceStore) bool {
	return mobileVpn.InstallNodePreferences(store)
}

func FixedNodes(request vpntun.NodeRequest) vpntun.NodeReply {
	return mobileVpn.Nodes(request)
}
