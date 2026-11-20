#ifndef CB_VPN_V1_H
#define CB_VPN_V1_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// An entered start consumes owned_fd on every path. The platform retains its
// original fd. Register protection for this generation before calling start.
// Options JSON provides mtu, addresses (CIDRs), dnsHijack, private home, and
// networkGeneration from a successful cb_network_submit_v1 receipt.
// A zero transport result supplies an owned UTF-8 JSON snapshot. Release the
// snapshot through cb_free_v1. Nonzero transport status has no JSON snapshot.
int32_t cb_vpn_start_v1(uint64_t generation, int32_t owned_fd,
    uint8_t *configuration, uint32_t configuration_size,
    uint8_t *options_json, uint32_t options_size,
    uint8_t **output, uint32_t *output_size);
// Pure proxy has no TUN descriptor or VPN protection registration. Options
// JSON contains private home and networkGeneration.
int32_t cb_proxy_start_v1(uint64_t generation,
    uint8_t *configuration, uint32_t configuration_size,
    uint8_t *options_json, uint32_t options_size,
    uint8_t **output, uint32_t *output_size);
// Stop and query address the shared process run in either mode.
int32_t cb_vpn_stop_v1(uint64_t generation, uint8_t **output, uint32_t *output_size);
int32_t cb_vpn_query_v1(uint64_t generation, uint8_t **output, uint32_t *output_size);

#ifdef __cplusplus
}
#endif

#endif
