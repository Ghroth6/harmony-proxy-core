//go:build linux && ohos

package bridge

/*
#include <stdint.h>
*/
import "C"

import (
	"bytes"
	"encoding/json"
	"io"
	"unsafe"

	"github.com/metacubex/mihomo/mobile/profile"
	"github.com/metacubex/mihomo/mobile/validation"
)

//export cb_profile_prepare_v1
func cb_profile_prepare_v1(configuration *C.uint8_t, configurationSize C.uint32_t, operation *C.uint8_t, operationSize C.uint32_t, preparationRoot *C.uint8_t, preparationRootSize C.uint32_t, output **C.uint8_t, outputSize *C.uint32_t) C.int32_t {
	return prepareProfileRequest(configuration, configurationSize, operation, operationSize, preparationRoot, preparationRootSize, output, outputSize, false)
}

//export cb_profile_prepare_scoped_v1
func cb_profile_prepare_scoped_v1(configuration *C.uint8_t, configurationSize C.uint32_t, operation *C.uint8_t, operationSize C.uint32_t, control *C.uint8_t, controlSize C.uint32_t, output **C.uint8_t, outputSize *C.uint32_t) C.int32_t {
	return prepareProfileRequest(configuration, configurationSize, operation, operationSize, control, controlSize, output, outputSize, true)
}

func prepareProfileRequest(configuration *C.uint8_t, configurationSize C.uint32_t, operation *C.uint8_t, operationSize C.uint32_t, control *C.uint8_t, controlSize C.uint32_t, output **C.uint8_t, outputSize *C.uint32_t, scoped bool) C.int32_t {
	if output == nil || outputSize == nil {
		return 1
	}
	*output, *outputSize = nil, 0
	if configurationSize > validation.MaxInputBytes || (configuration == nil && configurationSize != 0) ||
		operation == nil || operationSize == 0 || operationSize > validation.MaxOperationBytes ||
		controlSize > validation.MaxInputBytes || (control == nil && controlSize != 0) {
		return 1
	}
	if scoped && (controlSize == 0 || controlSize > 32768) {
		return 1
	}
	controlBytes := C.GoBytes(unsafe.Pointer(control), C.int(controlSize))
	var scope profile.MaterialScope
	var root string
	if scoped {
		var options struct {
			PreparationRoot string `json:"preparationRoot"`
			profile.MaterialScope
		}
		decoder := json.NewDecoder(bytes.NewReader(controlBytes))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&options) != nil || decoder.Decode(new(any)) != io.EOF ||
			options.PreparationRoot == "" || options.RuntimeHome == "" || options.ConfigurationID == "" {
			return 1
		}
		root, scope = options.PreparationRoot, options.MaterialScope
	} else {
		root = string(controlBytes)
	}
	input := C.GoBytes(unsafe.Pointer(configuration), C.int(configurationSize))
	id := string(C.GoBytes(unsafe.Pointer(operation), C.int(operationSize)))
	return writeReceipt(profile.PrepareScoped(id, input, root, scope), output, outputSize)
}
