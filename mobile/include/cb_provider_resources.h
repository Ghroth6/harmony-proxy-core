#ifndef CB_PROVIDER_RESOURCES_V1_H
#define CB_PROVIDER_RESOURCES_V1_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Operates on the active fixed engine's proxy and rule providers. The UTF-8 input
// supplies category (proxy or rule), generation, profileRevision, configurationId, action, name,
// attempt, challenge and remember. List requests can read a bounded offset/limit range
// (1..64 rows) and receive its total, or use the original v1 cursor/nextCursor form.
// Resource bytes stay in the core.
// On transport success the caller owns the bounded UTF-8 receipt and releases
// it using cb_free_v1. The receipt echoes the selected category. Proxy items report
// proxyCount and version; rule items report ruleCount.
int32_t cb_provider_resources_v1(uint8_t *input, uint32_t input_size,
    uint8_t *operation, uint32_t operation_size,
    uint8_t **output, uint32_t *output_size);

#ifdef __cplusplus
}
#endif

#endif
