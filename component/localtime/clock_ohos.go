//go:build ohos && cgo

package localtime

// #cgo LDFLAGS: -ltime_service_ndk
// #include <BasicServicesKit/time_service.h>
import "C"

import (
	_ "time/tzdata" // OHOS does not provide a Go-format zone file at Unix's default locations.
)

func platformZoneName() string {
	var id [128]C.char
	if C.OH_TimeService_GetTimeZone(&id[0], C.uint32_t(len(id))) != C.TIMESERVICE_ERR_OK {
		return ""
	}
	return C.GoString(&id[0])
}
