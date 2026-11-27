#ifndef CB_NETWORK_V1_H
#define CB_NETWORK_V1_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

int32_t cb_network_contract_version_v1(void);

// Input is the complete captured non-VPN observation. The caller owns the
// input during this call. A successful transport result returns an allocated
// UTF-8 JSON receipt, released with cb_free_v1. Only category published
// makes that online generation eligible for startup. A live update supplies
// ownerGeneration (the initial, acquired observation) and a strictly newer
// generation. After release, updates from that owner are stale.
int32_t cb_network_submit_v1(uint8_t *input, uint32_t input_size,
    uint8_t *operation, uint32_t operation_size,
    uint8_t **output, uint32_t *output_size);

#ifdef __cplusplus
}
#endif

#endif
