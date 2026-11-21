#ifndef CB_PROXY_RESOURCES_V1_H
#define CB_PROXY_RESOURCES_V1_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Operates on the active fixed engine's proxy providers. Input is UTF-8 JSON
// with generation, profileRevision, configurationId, action, name, attempt,
// challenge, remember and cursor. The receipt contains the operation outcome,
// provider states and optional next cursor. Free its buffer with cb_free_v1.
int32_t cb_proxy_resources_v1(uint8_t *input, uint32_t input_size,
    uint8_t *operation, uint32_t operation_size,
    uint8_t **output, uint32_t *output_size);

#ifdef __cplusplus
}
#endif

#endif
