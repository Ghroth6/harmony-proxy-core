#ifndef CB_GEO_V1_H
#define CB_GEO_V1_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Local Geo storage. The application supplies an owned absolute store root
// and a typed command. File bytes are passed separately from JSON.
// The pending/decide commands use an empty body and return only display
// hosts, opaque challenge identities and decisions for that profile.
int32_t cb_geo_file_v1(uint8_t *data, uint32_t size,
    uint8_t *command, uint32_t command_size,
    uint8_t **output, uint32_t *output_size);

// Requests the actual running generation and profile revision to adopt the
// exact manually saved digest. The receipt distinguishes unused and applied.
// The caller frees both kinds of receipts with cb_free_v1.
int32_t cb_geo_adopt_v1(uint8_t *input, uint32_t input_size,
    uint8_t *operation, uint32_t operation_size,
    uint8_t **output, uint32_t *output_size);

#ifdef __cplusplus
}
#endif

#endif
