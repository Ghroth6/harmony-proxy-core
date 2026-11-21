#ifndef CB_PROFILE_V1_H
#define CB_PROFILE_V1_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// The caller uses this only in the separate preparation process and supplies
// an existing private writable preparation root. The library creates a fresh
// child directory under that root. A zero transport status returns an owned
// UTF-8 JSON receipt, which the caller releases with cb_free_v1.
int32_t cb_profile_prepare_v1(uint8_t *configuration, uint32_t configuration_size,
    uint8_t *operation, uint32_t operation_size,
    uint8_t *preparation_root, uint32_t preparation_root_size,
    uint8_t **output, uint32_t *output_size);

// The control JSON supplies preparationRoot, runtimeHome and configurationId.
// Preparation reads referenced material from the selected configuration's
// private reference directory. Release the JSON receipt with cb_free_v1.
int32_t cb_profile_prepare_scoped_v1(uint8_t *configuration, uint32_t configuration_size,
    uint8_t *operation, uint32_t operation_size,
    uint8_t *control, uint32_t control_size, uint8_t **output, uint32_t *output_size);

#ifdef __cplusplus
}
#endif

#endif
