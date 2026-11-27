//go:build linux && ohos && with_gvisor

package bridge

/*
#include <stdint.h>
*/
import "C"

import (
	"unsafe"

	"github.com/metacubex/mihomo/mobile/protection"
	"github.com/metacubex/mihomo/mobile/validation"
	"github.com/metacubex/mihomo/mobile/vpntun"
)

//export cb_proxy_start_v1
func cb_proxy_start_v1(generation C.uint64_t, configuration *C.uint8_t, configurationSize C.uint32_t, optionsJSON *C.uint8_t, optionsSize C.uint32_t, output **C.uint8_t, outputSize *C.uint32_t) C.int32_t {
	if !clearVpnOutput(output, outputSize) {
		return 1
	}
	id := uint64(generation)
	if configuration == nil || configurationSize == 0 || configurationSize > validation.MaxInputBytes ||
		optionsJSON == nil || optionsSize == 0 || optionsSize > validation.MaxInputBytes {
		return writeReceipt(invalidProxyRequest(id), output, outputSize)
	}
	var options vpntun.ProxyOptions
	wire := C.GoBytes(unsafe.Pointer(optionsJSON), C.int(optionsSize))
	if !decodeRunOptions(wire, &options) {
		return writeReceipt(invalidProxyRequest(id), output, outputSize)
	}
	if mobileProtectionHookStatus != protection.Success {
		result := vpntun.Snapshot{Generation: id, State: "stopped", Code: "PROXY_SOCKET_ADMISSION_FAILED"}
		return writeReceipt(result, output, outputSize)
	}
	input := C.GoBytes(unsafe.Pointer(configuration), C.int(configurationSize))
	return writeReceipt(mobileVpn.StartProxy(id, input, options), output, outputSize)
}

func invalidProxyRequest(generation uint64) vpntun.Snapshot {
	return vpntun.Snapshot{Generation: generation, State: "stopped", Code: "PROXY_REQUEST_INVALID"}
}
