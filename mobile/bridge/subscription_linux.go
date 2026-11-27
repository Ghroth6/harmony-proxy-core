//go:build linux && ohos && with_gvisor

package bridge

/*
#include <stdint.h>
*/
import "C"

import (
	"context"
	"unsafe"

	"github.com/metacubex/mihomo/mobile/subscription"
	"github.com/metacubex/mihomo/mobile/validation"
)

type subscriptionReceipt struct {
	Generation uint64 `json:"generation"`
	RequestID  uint64 `json:"requestId"`
	subscription.Result
}

//export cb_subscription_fetch_v1
func cb_subscription_fetch_v1(generation, requestID C.uint64_t, url *C.uint8_t, urlSize, maxBytes C.uint32_t, metadata **C.uint8_t, metadataSize *C.uint32_t, body **C.uint8_t, bodySize *C.uint32_t) C.int32_t {
	return fetchSubscription(generation, requestID, url, urlSize, maxBytes, nil, 0, metadata, metadataSize, body, bodySize)
}

//export cb_subscription_fetch_with_consent_v1
func cb_subscription_fetch_with_consent_v1(generation, requestID C.uint64_t, url *C.uint8_t, urlSize, maxBytes C.uint32_t,
	consentJSON *C.uint8_t, consentSize C.uint32_t, metadata **C.uint8_t, metadataSize *C.uint32_t, body **C.uint8_t, bodySize *C.uint32_t) C.int32_t {
	return fetchSubscription(generation, requestID, url, urlSize, maxBytes, consentJSON, consentSize, metadata, metadataSize, body, bodySize)
}

func fetchSubscription(generation, requestID C.uint64_t, url *C.uint8_t, urlSize, maxBytes C.uint32_t,
	consentJSON *C.uint8_t, consentSize C.uint32_t, metadata **C.uint8_t, metadataSize *C.uint32_t, body **C.uint8_t, bodySize *C.uint32_t) C.int32_t {
	if metadata == nil || metadataSize == nil || body == nil || bodySize == nil {
		return 1
	}
	*metadata, *metadataSize, *body, *bodySize = nil, 0, nil, 0
	receipt := subscriptionReceipt{Generation: uint64(generation), RequestID: uint64(requestID)}
	if url == nil || urlSize == 0 || urlSize > validation.MaxInputBytes {
		receipt.Result = subscription.Result{Code: "HTTP_REQUEST_INVALID", Route: "none"}
		return writeReceipt(receipt, metadata, metadataSize)
	}
	var consent *subscription.DowngradeConsent
	if consentSize != 0 {
		consent = new(subscription.DowngradeConsent)
		if consentJSON == nil || consentSize > 131072 || !decodeRunOptions(C.GoBytes(unsafe.Pointer(consentJSON), C.int(consentSize)), consent) ||
			consent.From == "" || len(consent.From) > subscription.MaxTransitionBytes ||
			consent.Target == "" || len(consent.Target) > subscription.MaxTransitionBytes {
			receipt.Result = subscription.Result{Code: "HTTP_REQUEST_INVALID", Route: "none"}
			return writeReceipt(receipt, metadata, metadataSize)
		}
	}
	rawURL := string(C.GoBytes(unsafe.Pointer(url), C.int(urlSize)))
	receipt.Result = mobileVpn.FetchWithConsent(context.Background(), receipt.Generation, receipt.RequestID, rawURL, int64(maxBytes), consent)
	if status := writeReceipt(receipt, metadata, metadataSize); status != 0 {
		return status
	}
	if len(receipt.Body) != 0 {
		*body = (*C.uint8_t)(C.CBytes(receipt.Body))
		*bodySize = C.uint32_t(len(receipt.Body))
	}
	return 0
}

//export cb_subscription_cancel_v1
func cb_subscription_cancel_v1(generation, requestID C.uint64_t) C.int32_t {
	if generation == 0 || generation > 0x7fffffff || requestID == 0 || requestID > subscription.MaxRequestID {
		return 1
	}
	if !mobileVpn.CancelFetch(uint64(generation), uint64(requestID)) {
		return 2
	}
	return 0
}
