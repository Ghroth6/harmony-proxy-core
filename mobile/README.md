# Clashoh core library

The mobile library builds from fixed [Mihomo 3f27ef39](https://github.com/MetaCubeX/mihomo/commit/3f27ef39f8c96bbfbc8b0b9bb10f5c9ef60149d8) for the [clashoh application](https://github.com/Ghroth6/clashbox-meta). The first slice exposes build identity and the existing Mihomo format check. A successful decode reports incomplete validation. Effective configuration preparation, platform callbacks and runtime control have separate contracts.

The C ABI exports `cb_abi_version_v1`, `cb_core_identity_v1`, `cb_validate_v1` and `cb_free_v1`. Identity and validation accept output pointers and return a status and an allocated UTF-8 JSON buffer. The caller releases the buffer with `cb_free_v1`. Build identity includes `version` from Mihomo, the actual core build commit, the fixed upstream commit, the name and the ABI version. The build stamps a version label based on the fixed upstream alpha revision. The format receipt preserves its existing identity fields and validation limits.

On Windows, use `scripts/build-mobile.ps1` with the verified OHOS Go binary and its build receipt, the installed Native SDK, and a module cache seeded from the fixed dependencies. The script produces `libcb_validation.so` and a sibling `build-inputs.json`. Its default target is `arm64-v8a`. Pass `-RunRoot` to keep evidence outside the checkout and `-BuildCache` to use a separate compiler cache. The module graph, ELF, exported symbols and toolchain identity are saved with the library.

The first slice uses the fixed source tree's empty CA asset and bundles no Geo files. The receipt records the exact asset hash and size. Android release CA refresh, TLS trust in actual network use and device loading each require their corresponding evidence. The build selects the upstream `no_fake_tcp` stub for the confirmed OHOS limit.

## System VPN start and stop

The OHOS library exports the [VPN operation ABI](include/cb_vpn.h) and the [socket protection ABI](include/cb_protection.h). The application registers its protection callback for one generation before it supplies the effective configuration and a duplicated TUN fd. The core receives ownership of that duplicate on entry. The platform still owns the original fd. A rejected protection callback stops that physical socket before it connects or sends. The gate uses the upstream Mihomo socket hook for this path.

The core binds its process home to an app-private directory. It applies ordinary listener and rule configuration through Mihomo, checks actual listener registration, and attaches the upstream gVisor and Mihomo TUN handlers to the owned descriptor. The OHOS descriptor uses nonblocking packet I/O and a wake pipe, following the fd path demonstrated in [the fixed-core device experiment](https://github.com/Ghroth6/clashbox-meta/issues/85). A platform Fstat result is unnecessary for fd admission.

The runtime snapshot contains the generation, a state and a stable error code. `running` owns the TUN and accepted configuration. `failed` indicates transport I/O failed while ownership is still active. Request stop to release it. `stopped` reports core cleanup completion, while `cleanup-failed` preserves unresolved cleanup. The application separately observes platform destruction. `absent` means this core has no result for the requested generation. Stop rejects fresh inbound work before joining TUN I/O and admitted forwarding callbacks. System DNS updates, reload, and protocol-specific worker retirement have separate validation coverage.

## Subscription download

The [subscription download ABI](include/cb_subscription.h) borrows the running generation's existing Mihomo HTTP path. A synchronous error before the internal pipe is delivered permits the existing direct dial. Subsequent proxy, rule or TLS failures return to the caller on the same route. The receipt reports which transport accepted each hop. `none` means neither transport received the request.

The operation returns bounded original bytes and response metadata after a successful HTTP response. HTTPS to HTTP redirects require a decision before the cleartext request is sent. A stopped generation rejects new requests and cancels its in-flight downloads. The application provides the stopped-state platform download path and owns validation, persistence and renewal policy.
