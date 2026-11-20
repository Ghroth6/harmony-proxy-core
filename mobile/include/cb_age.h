#ifndef CLASHBOX_AGE_H
#define CLASHBOX_AGE_H
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif

/* Per-call armor opening. Identity and output must stay private.
 * 0 success, 1 arguments, 2 identity required, 3 invalid identity, 4 cannot open.
 * Output is owned by the caller and released with cb_free_v1. */
int32_t cb_age_open_v1(uint8_t *input, uint32_t input_size, uint8_t *identity, uint32_t identity_size,
                       uint8_t **output, uint32_t *output_size);

/* generate-x25519, generate-hybrid, derive, validate-public.
 * Output is a private JSON receipt and can include a generated secret key. */
int32_t cb_age_key_v1(uint8_t *operation, uint32_t operation_size, uint8_t *input, uint32_t input_size,
                      uint8_t **output, uint32_t *output_size);

#ifdef __cplusplus
}
#endif
#endif
