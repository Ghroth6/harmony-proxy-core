//go:build linux && ohos

package bridge

/*
#include <stdint.h>
*/
import "C"

import (
	"unsafe"

	"github.com/metacubex/mihomo/mobile/ageinput"
	"github.com/metacubex/mihomo/mobile/validation"
)

//export cb_age_open_v1
func cb_age_open_v1(input *C.uint8_t, inputSize C.uint32_t, identity *C.uint8_t, identitySize C.uint32_t,
	output **C.uint8_t, outputSize *C.uint32_t) C.int32_t {
	if output == nil || outputSize == nil {
		return C.int32_t(ageinput.InvalidArguments)
	}
	*output, *outputSize = nil, 0
	if input == nil || inputSize == 0 || inputSize > validation.MaxInputBytes ||
		(identity == nil && identitySize != 0) || identitySize > ageinput.KeyLimit {
		return C.int32_t(ageinput.InvalidArguments)
	}
	source := C.GoBytes(unsafe.Pointer(input), C.int(inputSize))
	key := C.GoStringN((*C.char)(unsafe.Pointer(identity)), C.int(identitySize))
	plain, code := ageinput.Open(source, key)
	if code == ageinput.Success {
		*output, *outputSize = (*C.uint8_t)(C.CBytes(plain)), C.uint32_t(len(plain))
	}
	return C.int32_t(code)
}

//export cb_age_key_v1
func cb_age_key_v1(operation *C.uint8_t, operationSize C.uint32_t, input *C.uint8_t, inputSize C.uint32_t,
	output **C.uint8_t, outputSize *C.uint32_t) C.int32_t {
	if output == nil || outputSize == nil {
		return 1
	}
	*output, *outputSize = nil, 0
	if operation == nil || operationSize == 0 || operationSize > 32 || (input == nil && inputSize != 0) || inputSize > ageinput.KeyLimit {
		return 1
	}
	action := C.GoStringN((*C.char)(unsafe.Pointer(operation)), C.int(operationSize))
	text := C.GoStringN((*C.char)(unsafe.Pointer(input)), C.int(inputSize))
	return writeReceipt(ageinput.Key(action, text), output, outputSize)
}
