//go:build linux && ohos && with_gvisor

package bridge

/*
#include <stdint.h>
*/
import "C"

import (
	"unsafe"

	"github.com/metacubex/mihomo/mobile/validation"
	"github.com/metacubex/mihomo/mobile/vpntun"
)

//export cb_provider_resources_v1
func cb_provider_resources_v1(input *C.uint8_t, inputSize C.uint32_t, operation *C.uint8_t, operationSize C.uint32_t,
	output **C.uint8_t, outputSize *C.uint32_t) C.int32_t {
	if output == nil || outputSize == nil {
		return 1
	}
	*output, *outputSize = nil, 0
	if input == nil || inputSize == 0 || inputSize > 4096 || operation == nil ||
		operationSize == 0 || operationSize > validation.MaxOperationBytes {
		return 1
	}
	request, err := vpntun.DecodeProviderResourceRequest(C.GoBytes(unsafe.Pointer(input), C.int(inputSize)))
	if err != nil {
		return 1
	}
	result := struct {
		RequestID string `json:"requestId"`
		vpntun.ProviderResourceReceipt
	}{
		RequestID:               string(C.GoBytes(unsafe.Pointer(operation), C.int(operationSize))),
		ProviderResourceReceipt: mobileVpn.ProviderResources(request),
	}
	return writeReceipt(result, output, outputSize)
}
