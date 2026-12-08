# Clashoh core library

The mobile library builds from fixed [Mihomo v1.19.34](https://github.com/MetaCubeX/mihomo/commit/0455d0d28c4526937380505153e65a843d8612e8) for the [clashoh application](https://github.com/Ghroth6/clashbox-meta). The first slice exposes build identity and the existing Mihomo format check. A successful decode reports incomplete validation. Effective configuration preparation, platform callbacks and runtime control have separate contracts.

The C ABI exports `cb_abi_version_v1`, `cb_core_identity_v1`, `cb_validate_v1` and `cb_free_v1`. Identity and validation accept output pointers and return a status and an allocated UTF-8 JSON buffer. The caller releases the buffer with `cb_free_v1`. Build identity includes `version` from Mihomo, the actual core build commit, the fixed upstream commit, the name and the ABI version. The build stamps a version label based on the fixed upstream alpha revision. The format receipt preserves its existing identity fields and validation limits.

On Windows, use `scripts/build-mobile.ps1` with the verified OHOS Go binary and its build receipt, the installed Native SDK, and a module cache seeded from the fixed dependencies. The script produces `libcb_validation.so` and a sibling `build-inputs.json`. Its default target is `arm64-v8a`. Pass `-RunRoot` to keep evidence outside the checkout and `-BuildCache` to use a separate compiler cache. The module graph, ELF, exported symbols and toolchain identity are saved with the library.

The first slice uses the fixed source tree's empty CA asset and bundles no Geo files. The receipt records the exact asset hash and size. Android release CA refresh, TLS trust in actual network use and device loading each require their corresponding evidence. The build selects the upstream `no_fake_tcp` stub for the confirmed OHOS limit.

## Scoped profile preparation

The [profile preparation ABI](include/cb_profile.h) runs in the separate preparation process. The application passes a private writable preparation root. For each checked input, the core creates an empty child directory, shares the effective YAML decode and OHOS normalization with VPN startup, invokes the fixed Mihomo parser, disposes of parsed adapters and restores its prior home. A process that has taken the runtime role returns `PROFILE_PROCESS_DEFERRED`.

The readiness receipt binds the exact input digest and parser identity. The current safe scope includes protocol constructors with bounded ownership, static select groups, and rules without resource dependencies. Provider graphs, Geo references including nested rule expressions, encrypted profiles and unaudited constructors return a deferred receipt. Ready covers semantic parsing and cleanup in this scope. Preparation validates fake-IP ranges and filters with an in-memory pool. Only the runtime opens the app-private persistent cache. Actual binding, network use and configuration adoption are subsequent runtime operations.

The fixed parser temporarily applies general settings, and some rule and DNS parse paths can initialize Geo databases or persistent fake-IP storage. The admission checks keep those paths outside this operation. The safe parsers create local objects with no provider initialization, active network tasks or opened listeners, including parse failures after a proxy has been constructed. Unexpected scratch files are retained and reported as a cleanup failure.

## System VPN start and stop

The OHOS build stages the pinned sing-tun module for IPv4 ICMP. An unprivileged ping socket uses the kernel's implicit bind on connect after socket protection. Raw sockets and IPv6 keep the upstream explicit bind. The build receipt records both socket source hashes.

The OHOS library exports the [VPN operation ABI](include/cb_vpn.h) and the [socket protection ABI](include/cb_protection.h). The application registers its protection callback for one generation before it supplies the effective configuration and a duplicated TUN fd. The core receives ownership of that duplicate on entry. The platform still owns the original fd. A rejected protection callback stops that physical socket before it connects or sends. The gate uses the upstream Mihomo socket hook for this path.

Both VPN and pure proxy runs check descriptor pressure at the physical socket hook. OHOS briefly duplicates the socket and closes the duplicate. If duplication fails or the lowest available descriptor exceeds three quarters of the process soft limit, the new connection fails before the protection callback. A failed limit lookup uses 1024. Established connections stay open and each new socket checks the current limit again.

The core binds its process home to an app-private directory. It applies ordinary listener and rule configuration through Mihomo, checks actual listener registration, and attaches the upstream gVisor and Mihomo TUN handlers to the owned descriptor. The OHOS descriptor uses nonblocking packet I/O and a wake pipe, following the fd path demonstrated in [the fixed-core device experiment](https://github.com/Ghroth6/clashbox-meta/issues/85). A platform Fstat result is unnecessary for fd admission.

The runtime snapshot contains the generation, a state and a stable error code. A `running` generation owns the accepted configuration and the resources for its mode. For VPN, `failed` indicates transport I/O failed while ownership is still active. Request stop to release it. `stopped` reports core cleanup completion, while `cleanup-failed` preserves unresolved cleanup. The application separately observes platform destruction. `absent` means this core has no result for the requested generation.

系统 VPN 和纯代理共用手动停机契约。Stop 封住入口，立即中断已登记的连接（含 TCP 半关闭），取消本轮解析、拨号、早期握手与辅助任务，并尽早关闭代理和控制器监听。确认核心持有的描述符、socket 保护准入和网络租约已释放、FakeIP 状态已保存后，才能返回 `stopped`。旧代只有已失去发布资格、不再写回且不占用排他资源的只读尾部可以继续退场。

核心默认最多等待 3 秒。未退场的回调返回 `cleanup-failed / VPN_CALLBACKS_PENDING`，未完成的保护回调可返回 `VPN_PROTECTION_RELEASE_PENDING`。FakeIP 状态写入暂时失败返回 `VPN_FAKEIP_SAVE_PENDING`，同代重试继续保存原池。此时新代启动受限，同代 Stop 可在占用解除后重新确认。设备关闭等不可逆错误保留 `VPN_RELEASE_FAILED`。应用另有 20 秒观察窗口，在确认清理完成前保留资源账目。详见应用仓 ADR 0006。

The same [run API](include/cb_vpn.h) starts a pure proxy with `cb_proxy_start_v1`. It takes no TUN descriptor and rejects a configuration without usable explicit listeners. Its socket admission is exclusive to the selected no-TUN run. VPN startup still requires a platform protection callback. Stop and query address either kind of run. During startup the engine keeps external ingress suspended until the required listeners and any requested TUN are ready. Stop closes fresh socket admission during pending startup and rejects late activation; the result settles after acquired resources are released.

The same-run `cb_run_reload_v1` checks the generation and expected applied profile revision. It starts at revision 1 and advances only after the replacement has been applied and its required listeners have actually bound. Preparation-scope refusal leaves the original configuration active. An accepted reload uses the existing descriptor, socket admission and network lease. It suspends new ingress, settles outstanding subscription transfers, and uses the fixed Mihomo executor. Failure during actual parsing or binding stops that generation without reapplying the old profile. Stop can withdraw activation while reload is pending. The reply separates state and applied revision from the caller's independent saved-file result.

### Named listeners

Mobile preprocessing filters the three named transparent types `tun`, `redir` and `tproxy`. Explicit top-level `redir-port`, `tproxy-port` or iptables activation returns an unsupported-input code. The preparation process parses the retained definitions in memory. Certificates, listeners and protocol workers are created or acquired at runtime.

The mobile executor checks the actual socket acquisitions of each required named entry. A failed bind closes the entry's partial sockets and stops the run before it becomes ready. Stop also reports a release failure when a named listener's close fails. The [BC-11 host matrix](vpntun/named_test.go) checks all 20 fixed types. It observes filtering for three and checks loopback binds, conflicting second ports and rebinding for the 17 retained types. Separate requests exercise named HTTP and SOCKS forwarding. Target-system binding and peer interoperability have their own evidence.

## 资源提供者

节点、资源提供者和 Geo 操作均按运行代次、配置版本和配置 ID 核对当前图。[资源提供者 ABI](include/cb_provider_resources.h) 接收 `category` 为 `proxy` 或 `rule` 的请求。列表、更新、取消、确认与放弃 HTTPS 降级共用同一入口。回执携带请求的类别及运行身份中的代次和配置版本。节点提供者条目报告 `proxyCount` 和 `version`，规则提供者条目报告 `ruleCount`。清单每页最多 64 项。

节点提供者接受新成员后同步实际代理组。重载和停止分别结束旧规则提供者的工作并释放其资源。取消只作用于选定类别、名称和尝试号，旧运行或旧版本的迟到结果返回 `RESOURCE_RUN_CHANGED`。调用方通过 `cb_free_v1` 释放回执。

## Initial platform network

The [network snapshot ABI](include/cb_network.h) accepts a complete non-VPN observation with a monotonic generation, underlying network ID, interface details and DNS endpoints. Startup takes a lease on the exact observed online generation. Snapshot replacement returns busy while the run holds that lease, including when cleanup is unresolved. Live network changes have a separate lifecycle contract.

On OHOS the system resolver uses the accepted DNS endpoints. A missing, offline or empty DNS observation fails system resolution without sending to native or implicit public resolvers. An online snapshot with no DNS can still admit IP-literal routes. Cache entries and pending answers belong to their observed network generation. Configured DNS policy remains an independent input. An explicit DNS listener requires both TCP and UDP bindings. Runtime reload and normal stop save the current fake-IP allocation state before retiring the relevant pool.

## Subscription download

The [subscription download ABI](include/cb_subscription.h) borrows the running generation's existing Mihomo HTTP path. A synchronous error before the internal pipe is delivered permits the existing direct dial. Subsequent proxy, rule or TLS failures return to the caller on the same route. The receipt reports which transport accepted each hop. `none` means neither transport received the request.

The operation returns bounded original bytes and response metadata after a successful HTTP response. HTTPS to HTTP redirects require a decision before the cleartext request is sent. A stopped generation rejects new requests and cancels its in-flight downloads. The application provides the stopped-state platform download path and owns validation, persistence and renewal policy.

`cb_subscription_fetch_with_consent_v1` receives an optional permit for the exact HTTPS and proposed HTTP URLs from the prior challenge. The permit authorizes one matching hop per invocation. The core checks the actual redirect before dialing and reports a new challenge if either URL changes. Only the application can bind a remembered grant to the saved source and offer a new invocation.

The [age input ABI](include/cb_age.h) opens armor using an explicit identity for each call. The application keeps the encrypted original and passes effective YAML through its usual prepare and run transactions. The key helper generates X25519 and ML-KEM-768/X25519 pairs or validates and derives recipients. Neither mobile operation installs a process-wide key.

## Run traffic

The VPN bridge exports `cb_run_traffic_v1` for the currently owned generation. The result contains an optional sample of upload and download bytes from the upstream Mihomo tracker, including its DIRECT path, since the generation activated. The sample reports elapsed monotonic milliseconds from activation. Startup uses a read-only baseline and same-generation reload retains it. Unavailable runs, transitions and counter regressions provide an explicit code and omit the sample. The display computes bytes per second from two valid samples of the same run.

## Device time zone

On OHOS the core reads the current system zone ID through TimeService when
projecting local timestamps. The structured controller log, core console logs,
DNS cache expiry text, connection start, delay histories, provider updates and
rule hit/miss times use that zone. A saved instant keeps its Unix time across a
zone change. The bundled Go zone rules resolve offsets at that instant,
including daylight-saving transitions. An unavailable or unrecognised zone
uses UTC. This runs in either service process. Subscription work uses its own
absolute deadlines and platform events. Third-party internals that read Go's
process-wide time.Local continue to use Go's default zone.
