//go:build linux && ohos

package bridge

/*
#include <stdint.h>
*/
import "C"

import (
	"unsafe"

	"github.com/metacubex/mihomo/mobile/network"
	"github.com/metacubex/mihomo/mobile/validation"
)

//export cb_network_contract_version_v1
func cb_network_contract_version_v1() C.int32_t { return network.ContractVersion }

//export cb_network_submit_v1
func cb_network_submit_v1(input *C.uint8_t, inputSize C.uint32_t, operation *C.uint8_t, operationSize C.uint32_t, output **C.uint8_t, outputSize *C.uint32_t) C.int32_t {
	if output == nil || outputSize == nil {
		return 1
	}
	*output, *outputSize = nil, 0
	if input == nil || inputSize == 0 || inputSize > network.MaxInputBytes ||
		operation == nil || operationSize == 0 || operationSize > validation.MaxOperationBytes {
		return 1
	}
	bytes := C.GoBytes(unsafe.Pointer(input), C.int(inputSize))
	id := string(C.GoBytes(unsafe.Pointer(operation), C.int(operationSize)))
	return writeReceipt(network.Submit(id, bytes), output, outputSize)
}
