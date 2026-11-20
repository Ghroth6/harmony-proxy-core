//go:build linux && ohos

package bridge

/*
#include <stdint.h>
*/
import "C"

import (
	"unsafe"

	"github.com/metacubex/mihomo/mobile/profile"
	"github.com/metacubex/mihomo/mobile/validation"
)

//export cb_profile_prepare_v1
func cb_profile_prepare_v1(configuration *C.uint8_t, configurationSize C.uint32_t, operation *C.uint8_t, operationSize C.uint32_t, preparationRoot *C.uint8_t, preparationRootSize C.uint32_t, output **C.uint8_t, outputSize *C.uint32_t) C.int32_t {
	if output == nil || outputSize == nil {
		return 1
	}
	*output, *outputSize = nil, 0
	if configurationSize > validation.MaxInputBytes || (configuration == nil && configurationSize != 0) ||
		operation == nil || operationSize == 0 || operationSize > validation.MaxOperationBytes ||
		preparationRootSize > validation.MaxInputBytes || (preparationRoot == nil && preparationRootSize != 0) {
		return 1
	}
	input := C.GoBytes(unsafe.Pointer(configuration), C.int(configurationSize))
	id := string(C.GoBytes(unsafe.Pointer(operation), C.int(operationSize)))
	root := string(C.GoBytes(unsafe.Pointer(preparationRoot), C.int(preparationRootSize)))
	return writeReceipt(profile.Prepare(id, input, root), output, outputSize)
}
