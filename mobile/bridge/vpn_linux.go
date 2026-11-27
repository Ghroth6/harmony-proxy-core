//go:build linux && ohos && with_gvisor

package bridge

/*
#include <stdint.h>
*/
import "C"

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"unsafe"

	"github.com/metacubex/mihomo/mobile/validation"
	"github.com/metacubex/mihomo/mobile/vpntun"
	"golang.org/x/sys/unix"
)

var mobileVpn = vpntun.NewEngine(&mobileProtectionGate)

//export cb_vpn_start_v1
func cb_vpn_start_v1(generation C.uint64_t, ownedFD C.int32_t, configuration *C.uint8_t, configurationSize C.uint32_t, optionsJSON *C.uint8_t, optionsSize C.uint32_t, output **C.uint8_t, outputSize *C.uint32_t) C.int32_t {
	if !clearVpnOutput(output, outputSize) {
		_ = unix.Close(int(ownedFD))
		return 1
	}
	id := uint64(generation)
	device, err := vpntun.TakeDescriptor(int(ownedFD))
	if err != nil {
		result := vpntun.Snapshot{Generation: id, State: "stopped", Code: "VPN_DESCRIPTOR_SETUP_FAILED"}
		var failure *vpntun.DescriptorSetupError
		if errors.As(err, &failure) && failure.Release != nil {
			result.State, result.Code = "cleanup-failed", "VPN_DESCRIPTOR_RELEASE_FAILED"
		}
		return writeReceipt(result, output, outputSize)
	}
	if configuration == nil || configurationSize == 0 || configurationSize > validation.MaxInputBytes ||
		optionsJSON == nil || optionsSize == 0 || optionsSize > validation.MaxInputBytes {
		return writeReceipt(invalidVpnRequest(id, device), output, outputSize)
	}
	var options vpntun.Options
	wire := C.GoBytes(unsafe.Pointer(optionsJSON), C.int(optionsSize))
	if !decodeRunOptions(wire, &options) {
		return writeReceipt(invalidVpnRequest(id, device), output, outputSize)
	}
	input := C.GoBytes(unsafe.Pointer(configuration), C.int(configurationSize))
	return writeReceipt(mobileVpn.Start(id, device, input, options), output, outputSize)
}

func decodeRunOptions(bytesJSON []byte, options any) bool {
	decoder := json.NewDecoder(bytes.NewReader(bytesJSON))
	decoder.DisallowUnknownFields()
	return decoder.Decode(options) == nil && decoder.Decode(new(any)) == io.EOF
}

func invalidVpnRequest(generation uint64, device vpntun.PacketDevice) vpntun.Snapshot {
	if err := device.Close(); err != nil {
		return vpntun.Snapshot{Generation: generation, State: "cleanup-failed", Code: "VPN_DESCRIPTOR_RELEASE_FAILED"}
	}
	return vpntun.Snapshot{Generation: generation, State: "stopped", Code: "VPN_REQUEST_INVALID"}
}

func clearVpnOutput(output **C.uint8_t, outputSize *C.uint32_t) bool {
	if output == nil || outputSize == nil {
		return false
	}
	*output = nil
	*outputSize = 0
	return true
}

//export cb_vpn_stop_v1
func cb_vpn_stop_v1(generation C.uint64_t, output **C.uint8_t, outputSize *C.uint32_t) C.int32_t {
	if !clearVpnOutput(output, outputSize) {
		return 1
	}
	return writeReceipt(mobileVpn.Stop(uint64(generation)), output, outputSize)
}

//export cb_vpn_query_v1
func cb_vpn_query_v1(generation C.uint64_t, output **C.uint8_t, outputSize *C.uint32_t) C.int32_t {
	if !clearVpnOutput(output, outputSize) {
		return 1
	}
	return writeReceipt(mobileVpn.Query(uint64(generation)), output, outputSize)
}

//export cb_run_reload_v1
func cb_run_reload_v1(generation, expectedRevision C.uint64_t, configuration *C.uint8_t, configurationSize C.uint32_t,
	output **C.uint8_t, outputSize *C.uint32_t) C.int32_t {
	if !clearVpnOutput(output, outputSize) {
		return 1
	}
	id := uint64(generation)
	if configuration == nil || configurationSize == 0 || configurationSize > validation.MaxInputBytes {
		return writeReceipt(vpntun.ReloadReceipt{Snapshot: vpntun.Snapshot{
			Generation: id, State: "absent", Code: "RUN_RELOAD_ARGUMENTS",
		}}, output, outputSize)
	}
	input := C.GoBytes(unsafe.Pointer(configuration), C.int(configurationSize))
	return writeReceipt(mobileVpn.Reload(id, uint64(expectedRevision), input), output, outputSize)
}

//export cb_run_traffic_v1
func cb_run_traffic_v1(generation C.uint64_t, output **C.uint8_t, outputSize *C.uint32_t) C.int32_t {
	if !clearVpnOutput(output, outputSize) {
		return 1
	}
	return writeReceipt(mobileVpn.Traffic(uint64(generation)), output, outputSize)
}
