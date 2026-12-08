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
// restore takes a kind and expected manual digest, no body; a live reader
// returns GEO_RUN_CHANGED. seed-fallback prepares a source-specific package
// without disturbing a manual override.
// observe-redirects returns missing asset and grant/one-use-marker facts without raw URLs.
// grant-redirect updates the exact observed source. pending/decide retain their original v1 reply.
int32_t cb_geo_file_v1(uint8_t *data, uint32_t size,
    uint8_t *command, uint32_t command_size,
    uint8_t **output, uint32_t *output_size);

// Requests the actual running generation and profile revision to adopt the
// exact manually saved digest. The receipt distinguishes unused and applied.
// With action=restore the same run identity guards removal and live fallback.
// GEO_FALLBACK_MISSING means the live matcher has no stored replacement for
// its actual source. The manual file remains saved. canSeedPackage identifies
// an exact package-eligible source without exposing its URL.
// The caller frees both kinds of receipts with cb_free_v1.
int32_t cb_geo_adopt_v1(uint8_t *input, uint32_t input_size,
    uint8_t *operation, uint32_t operation_size,
    uint8_t **output, uint32_t *output_size);

#ifdef __cplusplus
}
#endif

#endif
