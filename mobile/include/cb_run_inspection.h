#ifndef CB_RUN_INSPECTION_V1_H
#define CB_RUN_INSPECTION_V1_H
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif

// Read the live tracker, list active rules, or close one connection UUID.
// The caller supplies the generation, profile revision and configuration ID.
// A successful call returns owned UTF-8 JSON, to be released by cb_free_v1.
int32_t cb_run_inspection_v1(uint8_t *input, uint32_t input_size,
    uint8_t *operation, uint32_t operation_size, uint8_t **output, uint32_t *output_size);

#ifdef __cplusplus
}
#endif
#endif
