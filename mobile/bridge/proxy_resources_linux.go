//go:build linux && ohos && with_gvisor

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

	"github.com/metacubex/mihomo/mobile/validation"
	"github.com/metacubex/mihomo/mobile/vpntun"
)

//export cb_proxy_resources_v1
func cb_proxy_resources_v1(input *C.uint8_t, inputSize C.uint32_t, operation *C.uint8_t, operationSize C.uint32_t,
	output **C.uint8_t, outputSize *C.uint32_t) C.int32_t {
	if output == nil || outputSize == nil {
		return 1
	}
	*output, *outputSize = nil, 0
	if input == nil || inputSize == 0 || inputSize > 4096 || operation == nil ||
		operationSize == 0 || operationSize > validation.MaxOperationBytes {
		return 1
	}
	decoder := json.NewDecoder(bytes.NewReader(C.GoBytes(unsafe.Pointer(input), C.int(inputSize))))
	decoder.DisallowUnknownFields()
	var request vpntun.ProxyResourceRequest
	if err := decoder.Decode(&request); err != nil || decoder.Decode(new(any)) != io.EOF {
		return 1
	}
	result := struct {
		RequestID string `json:"requestId"`
		vpntun.ProxyResourceReceipt
	}{
		RequestID:            string(C.GoBytes(unsafe.Pointer(operation), C.int(operationSize))),
		ProxyResourceReceipt: mobileVpn.ProxyResources(request),
	}
	return writeReceipt(result, output, outputSize)
}
