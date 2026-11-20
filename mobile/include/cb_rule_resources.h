#ifndef CB_RULE_RESOURCES_V1_H
#define CB_RULE_RESOURCES_V1_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Operates on the active fixed engine's rule providers. The UTF-8 input
// supplies generation, profileRevision, configurationId, action, name,
// attempt, challenge, remember and cursor. Resource bytes stay in the core.
// On transport success the caller owns the bounded UTF-8 receipt and releases
// it using cb_free_v1. The receipt reports operation outcome separately.
int32_t cb_rule_resources_v1(uint8_t *input, uint32_t input_size,
    uint8_t *operation, uint32_t operation_size,
    uint8_t **output, uint32_t *output_size);

#ifdef __cplusplus
}
#endif

#endif
