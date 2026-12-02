//go:build linux && ohos && with_gvisor

package bridge

/*
#include <stdint.h>
*/
import "C"

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"strings"
	"unsafe"

	"github.com/metacubex/mihomo/mobile/georesource"
	"github.com/metacubex/mihomo/mobile/vpntun"
)

type geoFileRequest struct {
	Action string           `json:"action"`
	Root   string           `json:"root"`
	Kind   georesource.Kind `json:"kind"`
	Source string           `json:"source"`
	Digest string           `json:"digest"`
	Owner  string           `json:"owner"`
	ID     string           `json:"id"`
	Choice string           `json:"choice"`
}

type geoFileReceipt struct {
	Code  string             `json:"code"`
	Asset *georesource.Asset `json:"asset,omitempty"`
}

type geoObservationsReceipt struct {
	Code         string                            `json:"code"`
	Observations []georesource.RedirectObservation `json:"observations,omitempty"`
}

type geoConsentReceipt struct {
	Code       string                  `json:"code"`
	Challenges []georesource.Challenge `json:"challenges,omitempty"`
}

//export cb_geo_file_v1
func cb_geo_file_v1(data *C.uint8_t, size C.uint32_t, command *C.uint8_t, commandSize C.uint32_t,
	output **C.uint8_t, outputSize *C.uint32_t) C.int32_t {
	if output == nil || outputSize == nil {
		return 1
	}
	*output, *outputSize = nil, 0
	var request geoFileRequest
	if size > georesource.MaxBytes || (data == nil && size != 0) || !decodeGeoCommand(command, commandSize, &request) ||
		request.Root == "" || strings.ContainsRune(request.Root, '\x00') {
		return 1
	}
	store, err := georesource.NewStore(request.Root)
	if err != nil {
		return writeReceipt(geoFileReceipt{Code: georesource.ErrWrite.Error()}, output, outputSize)
	}
	if request.Action == "pending" || request.Action == "decide" || request.Action == "observe-redirects" || request.Action == "grant-redirect" {
		if size != 0 || request.Kind != "" || request.Source != "" || request.Digest != "" {
			return 1
		}
		if request.Action == "observe-redirects" || request.Action == "grant-redirect" {
			return writeReceipt(geoObservations(store, request), output, outputSize)
		}
		return writeReceipt(geoConsent(store, request), output, outputSize)
	}
	if request.Owner != "" || request.ID != "" || request.Choice != "" {
		return 1
	}
	input := bytes.NewReader(C.GoBytes(unsafe.Pointer(data), C.int(size)))
	var asset georesource.Asset
	switch request.Action {
	case "import":
		asset, err = store.Import(context.Background(), request.Kind, input)
	case "seed":
		asset, err = store.Seed(context.Background(), request.Kind, request.Source, request.Digest, input)
	case "seed-fallback":
		asset, err = store.SeedFallback(context.Background(), request.Kind, request.Source, request.Digest, input)
	case "restore":
		if size != 0 || request.Source != "" || request.Digest == "" {
			return 1
		}
		asset, err = store.Restore(context.Background(), request.Kind, request.Digest)
	case "current":
		if size != 0 {
			return 1
		}
		asset, _, err = store.Current(request.Kind, request.Source)
	default:
		return 1
	}
	if err != nil {
		code := georesource.RuntimeCode(err)
		if code == "" {
			code = georesource.ErrMissing.Error()
		}
		return writeReceipt(geoFileReceipt{Code: code}, output, outputSize)
	}
	return writeReceipt(geoFileReceipt{Asset: &asset}, output, outputSize)
}

func geoObservations(store *georesource.Store, request geoFileRequest) geoObservationsReceipt {
	if request.Action == "observe-redirects" {
		if request.ID != "" || request.Choice != "" {
			return geoObservationsReceipt{Code: georesource.ErrConsentStale.Error()}
		}
		rows, err := store.Redirects(request.Owner)
		return geoObservationsReceipt{Code: georesource.RuntimeCode(err), Observations: rows}
	}
	row, err := store.ChangeGrant(request.Owner, request.ID, request.Choice)
	if err != nil {
		return geoObservationsReceipt{Code: georesource.RuntimeCode(err)}
	}
	return geoObservationsReceipt{Observations: []georesource.RedirectObservation{row}}
}

func geoConsent(store *georesource.Store, request geoFileRequest) geoConsentReceipt {
	if request.Action == "pending" {
		if request.ID != "" || request.Choice != "" {
			return geoConsentReceipt{Code: georesource.ErrConsentStale.Error()}
		}
		items, err := store.Pending(request.Owner)
		return geoConsentReceipt{Code: georesource.RuntimeCode(err), Challenges: items}
	}
	item, err := store.Decide(request.Owner, request.ID, request.Choice)
	if err != nil {
		return geoConsentReceipt{Code: georesource.RuntimeCode(err)}
	}
	return geoConsentReceipt{Challenges: []georesource.Challenge{item}}
}

//export cb_geo_adopt_v1
func cb_geo_adopt_v1(input *C.uint8_t, inputSize C.uint32_t, operation *C.uint8_t, operationSize C.uint32_t,
	output **C.uint8_t, outputSize *C.uint32_t) C.int32_t {
	if output == nil || outputSize == nil {
		return 1
	}
	*output, *outputSize = nil, 0
	var request vpntun.GeoAdoptRequest
	if !decodeGeoCommand(input, inputSize, &request) || operation == nil || operationSize == 0 || operationSize > 128 {
		return 1
	}
	result := struct {
		RequestID string `json:"requestId"`
		vpntun.GeoAdoptRequest
		Use georesource.Adoption `json:"use"`
	}{string(C.GoBytes(unsafe.Pointer(operation), C.int(operationSize))), request, mobileVpn.AdoptGeo(request)}
	return writeReceipt(result, output, outputSize)
}

func decodeGeoCommand(pointer *C.uint8_t, length C.uint32_t, result any) bool {
	if pointer == nil || length == 0 || length > 4096 {
		return false
	}
	read := bytes.NewReader(C.GoBytes(unsafe.Pointer(pointer), C.int(length)))
	decoder := json.NewDecoder(read)
	decoder.DisallowUnknownFields()
	return decoder.Decode(result) == nil && decoder.Decode(new(any)) == io.EOF
}
