#ifndef CB_SUBSCRIPTION_V1_H
#define CB_SUBSCRIPTION_V1_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Fetch requires the current running generation and a unique active request
// ID. Maximum body bytes must be between 1 and INT32_MAX. Allow cancel to be
// called from a separate worker while fetch is blocked. A zero transport status
// returns owned UTF-8 JSON metadata. On HTTP success body is the original byte
// buffer, and an empty body may be null. Free each output using cb_free_v1.
int32_t cb_subscription_fetch_v1(uint64_t generation, uint64_t request_id,
    uint8_t *url, uint32_t url_size, uint32_t max_bytes,
    uint8_t **metadata, uint32_t *metadata_size, uint8_t **body, uint32_t *body_size);

// Optional consent JSON holds exact "from" (HTTPS) and "target" (HTTP) URLs
// for one transition. Zero bytes grant no permission. A blocked HTTP hop
// returns redirectFrom and redirectUrl before opening its connection.
int32_t cb_subscription_fetch_with_consent_v1(uint64_t generation, uint64_t request_id,
    uint8_t *url, uint32_t url_size, uint32_t max_bytes,
    uint8_t *consent_json, uint32_t consent_size,
    uint8_t **metadata, uint32_t *metadata_size, uint8_t **body, uint32_t *body_size);

// Cancel transport status: 0 cancellation requested, 1 invalid identifiers,
// 2 inactive request. The associated fetch returns its final settlement.
int32_t cb_subscription_cancel_v1(uint64_t generation, uint64_t request_id);

#ifdef __cplusplus
}
#endif

#endif
