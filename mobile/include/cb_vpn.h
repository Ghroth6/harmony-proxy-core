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
// A running sample reports tracked bytes and monotonic elapsed milliseconds; unavailable has no sample.
// The optional geo observation carries only already-loaded kinds and origins for the active profile revision.
int32_t cb_run_traffic_v1(uint64_t generation, uint8_t **output, uint32_t *output_size);
// Same-run replacement for either mode. The first running configuration has
// profile revision 1. Only an applied receipt advances the revision. A
// pre-load refusal leaves the run intact. Failure during load or binding stops
// it and reports cleanup. The caller releases the receipt with cb_free_v1.
int32_t cb_run_reload_v1(uint64_t generation, uint64_t expected_profile_revision,
    uint8_t *configuration, uint32_t configuration_size, uint8_t **output, uint32_t *output_size);
// Select a temporary mode for the running generation, or read the actual mode.
// Selection 0 reads, 1 selects rule, 2 selects global, and 3 selects direct.
// The receipt records the mode and whether this run has a temporary override.
int32_t cb_run_mode_v1(uint64_t generation, uint32_t selection,
    uint8_t **output, uint32_t *output_size);

#ifdef __cplusplus
}
#endif

#endif
