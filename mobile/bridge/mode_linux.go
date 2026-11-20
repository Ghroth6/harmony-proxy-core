//go:build linux && ohos && with_gvisor

package bridge

/*
#include <stdint.h>
*/
import "C"

import "github.com/metacubex/mihomo/mobile/vpntun"

//export cb_run_mode_v1
func cb_run_mode_v1(generation C.uint64_t, selection C.uint32_t,
	output **C.uint8_t, outputSize *C.uint32_t) C.int32_t {
	if !clearVpnOutput(output, outputSize) {
		return 1
	}
	id := uint64(generation)
	modes := [...]string{"", "rule", "global", "direct"}
	if uint32(selection) >= uint32(len(modes)) {
		return writeReceipt(vpntun.ModeReceipt{Generation: id, Code: "RUN_MODE_INVALID"}, output, outputSize)
	}
	return writeReceipt(mobileVpn.SessionMode(id, modes[selection]), output, outputSize)
}
