# IKAR global network firewall architecture

## Selected components

- Packet transport: upstream `heiher/hev-socks5-tunnel` Android AAR 2.20.0, pinned by SHA-256 in `scripts/fetch-hev-socks5-tunnel.sh`; the CI fetches and verifies the official AAR and the APK includes the ARMv7 native library.
- Policy engine: IKAR-owned deterministic Kotlin engine (`IkarNetworkPolicyEngine`), not copied from NetGuard.
- Decision persistence: Room entities/DAO; publish immutable in-memory rule snapshots to the packet-routing path.
- Local routing boundary: a loopback SOCKS5 router owned by IKAR. Hev forwards TUN TCP/UDP flows to this local router; the router asks the policy engine before opening/proxying a flow.
- Threat intelligence: reuse IKAR's local threat-intelligence store for domain/IP reputation; never require a cloud lookup for every packet.

## Why an IKAR-owned Kotlin policy engine

NetGuard is a useful reference for Android VPN behavior, but reusing its implementation would couple IKAR to another app's architecture and licensing/review obligations. IKAR already has threat-intelligence storage and Room dependencies. A small deterministic engine is easier to test and maintain alongside those modules.

Rules should support:
- app UID/package (where Android can identify the owner);
- domain (learned from DNS answers; TTL-bound domain-to-IP cache);
- IPv4/IPv6 address and CIDR;
- transport protocol (TCP/UDP) and destination port;
- network type (Wi-Fi/mobile) where available;
- action: BLOCK, ALLOW, or ASK/LOG (ASK is a UI state, not a packet-time prompt);
- enabled flag, priority, expiry, source, and reason.

Suggested evaluation order:
1. malformed or unsupported flow: reject safely and log;
2. explicit user BLOCK;
3. high-confidence threat-intelligence BLOCK;
4. explicit user ALLOW (never overrides a hard safety block unless the user changes that safety setting deliberately);
5. application-specific default;
6. global default.

The engine must return a compact decision object (action, matched rule ID, reason, confidence/source) and must not perform network I/O, disk I/O, or UI work on the packet hot path.

## Android app attribution

Android `VpnService.Builder.addAllowedApplication()` / `addDisallowedApplication()` provide VPN inclusion/exclusion lists, not a general packet firewall. For per-flow attribution, Android API 29+ exposes `ConnectivityManager.getConnectionOwnerUid(protocol, local, remote)` for TCP and UDP. The implementation must treat `Process.INVALID_UID` or lookup failures as UNKNOWN; it must not guess the originating app. Tests on Android 14 are required.

## Current integration status\n\n- Official Hev 2.20.0 AAR is pinned and fetched with SHA-256 verification in the Android CI build.
- `HevSocks5TunnelBridge` wraps the documented JNI start/stop/stats API and refuses to start unless the caller confirms that a local SOCKS5 relay is ready.
- The existing DNS-only VPN service is intentionally unchanged. The Hev bridge is not started yet because IKAR still needs its local SOCKS5 TCP/UDP relay and original-flow metadata path. Packaging a native tunnel library alone does not route traffic.

## Tunnel lifecycle and safety

1. Ask Android for VPN consent before establishing the TUN.
2. Build the TUN with IPv4 and IPv6 routes only after the Hev native library and local SOCKS router are ready.
3. Exclude/protect IKAR's own upstream sockets to prevent routing loops.
4. Start the router, then start Hev against its loopback SOCKS5 endpoint, then establish/activate the route in a controlled sequence.
5. If any component fails, close the TUN and all sockets and restore ordinary connectivity. Never leave a default route installed without a functioning forwarding path.
6. Stop in reverse order; handle VPN revocation, network changes, process death, and foreground-service lifecycle.
7. Keep the current DNS-only service available as a fallback until the global tunnel passes acceptance tests.

## Domain and encrypted traffic limits

The router can apply domain rules when a hostname is present in SOCKS5 requests or can be associated with a DNS response. Apps using DoH/DoT, hard-coded IPs, or encrypted protocols may hide the domain; IP/CIDR rules can still apply. This is not TLS interception and must not be described as inspecting HTTPS page contents.

## Acceptance tests before enabling global mode

- Native library builds and loads on ARMv7 Android 14.
- TUN start/stop, VPN revocation, and network switching do not strand connectivity.
- TCP and UDP IPv4 plus IPv6 pass tests.
- DNS A/AAAA, timeout, NXDOMAIN, malformed packets, and DNS cache expiry.
- Per-flow UID lookup for TCP and UDP; UNKNOWN UID behavior.
- App allow/block, domain allow/block, IP/CIDR, port, and protocol rules.
- Chrome plus at least two unrelated apps can browse/use network while the VPN is active.
- No routing loop, no accidental bypass for flows claimed as protected, and no crash on tunnel restart.
- APK contains the intended ARMv7 native library and its license notice.

Global mode remains disabled by default until these tests pass on a real Android 14 ARMv7 device.

## Original-flow UID attribution adapter

`AndroidFlowOwnerResolver` now wraps Android Q+ `ConnectivityManager.getConnectionOwnerUid` for TCP (6) and UDP (17). It accepts the source/destination IP bytes and ports from the original outbound packet, preserves all package names for shared UIDs, caches successful lookups for 60 seconds (maximum 2,048 tuples), and returns unknown rather than guessing when Android cannot resolve the owner.

Important integration boundary: this adapter is not yet called by the VPN service or Hev. It must be called by a packet-aware hook that sees each original tuple before SOCKS translation. Reading the same TUN descriptor in a second consumer is not a safe tap because it races Hev for packets. The next native task is therefore to patch/fork the Hev packet path to emit a small flow-metadata callback (protocol, source/destination addresses and ports) before conversion, or replace Hev with a forwarding engine that exposes equivalent metadata. Only then can the callback invoke this resolver and pass the UID/package identity to `IkarNetworkPolicyEngine`.

Unknown UID behavior: do not apply per-app rules to an unknown identity. Apply global domain/IP rules where possible, record attribution as unknown, and keep the existing safe forwarding behavior. A strict per-app block must not silently become a device-wide block.


## Firewall policy engine hardening (2026-12-04)

- Rule selection no longer depends on list insertion order. The engine applies explicit source precedence, then descending rule priority, then rule specificity, then a stable rule-ID tie-break.
- App UID/package rules do not match when the original flow owner UID is unknown. Unknown attribution remains explicit and cannot be converted into a guessed app identity.
- IP/CIDR matching parses IPv4 literals directly and accepts IPv6 only when the input is syntactically an IPv6 literal. This avoids accidental hostname resolution through `InetAddress.getByName` on a packet-processing path.
- Regression tests now cover IPv6 CIDR, unknown-UID behavior, hostname-vs-IP parsing, rule priority, specificity, and order independence.

This hardening improves the policy core but does not connect it to Hev packet forwarding. Per-app enforcement is still NOT active until the native original-flow metadata callback and the local SOCKS5 relay are implemented and exercised on Android 14 ARMv7. Global VPN routing remains disabled by default.

## Policy gate between native metadata and Kotlin policy

`IkarFlowPolicyGate` is the Kotlin boundary that a future native Hev metadata callback can invoke with the original packet tuple. It performs owner lookup, maps TCP/UDP, builds the engine flow, and returns a decision in one call. It never reads the TUN descriptor itself and must only receive the tuple captured before SOCKS translation.

- Unknown UID remains unknown; per-app rules do not match, while global IP/domain rules still can.
- Shared UIDs retain the complete package list. A package-specific rule is not applied by arbitrarily selecting the first package; UID rules remain available.
- Unsupported protocols and malformed tuple dimensions/ports are rejected before policy evaluation.
- The owner lookup is injected, so this gate is unit-testable without Android framework stubs.

This is an integration seam, not a live packet hook. No claim of per-app enforcement is made until Hev's native forwarding path calls it synchronously and end-to-end Android tests pass.


## Native Hev original-flow callback (IKAR patch)

The Android build no longer packages the unmodified upstream Hev binary. CI now:
1. Clones the pinned Hev 2.20.0 source commit `75dbc1e9ace6c70d3d1b94df7c283efe1de7effc` with its pinned submodules.
2. Verifies the upstream release AAR checksum and reuses its Java wrapper classes/manifest.
3. Applies `scripts/patch-hev-original-flow.py` and compiles a custom ARMv7 shared library with the Android NDK.
4. Replaces only the ARMv7 `libhev-socks5-tunnel.so` inside the AAR, then verifies the resulting APK's ELF architecture and callback symbol.

The native callback is synchronous and runs before SOCKS5 conversion:
- TCP hook: in Hev's lwIP accept handler. The accepted PCB's `remote_ip:remote_port` is the originating app endpoint and `local_ip:local_port` is the original destination.
- UDP hook: in Hev's per-session receive handler. lwIP's callback `addr:port` is the originating app endpoint; the PCB local endpoint is the destination that Hev itself uses to build the SOCKS5 target.
- Both paths invoke the JNI callback with protocol (6 or 17), source address/port, and destination address/port. TCP denial returns an lwIP reset; denied UDP datagrams are dropped before entering the SOCKS send queue.
- JNI attaches the Hev worker thread once and detaches it at thread exit. Java exceptions, invalid endpoint formatting, or callback failures are treated as deny. No TUN descriptor is read by a second consumer.

`HevNativeFlowCallback` is the Kotlin entry point. `HevSocks5TunnelBridge.installPolicyGate(...)` installs Android UID attribution and the IKAR policy evaluator; `updatePolicyRules(...)` atomically publishes new in-memory rules. The callback must be installed before starting Hev. The policy callback must not perform Room, DNS, network, or UI work. Without an installed policy, the callback preserves transport (allow) for compatibility; this is not enforcement. Unknown UID remains unknown, so per-app rules cannot match it.

The current hook supplies original IP/port/protocol and Android UID attribution. It does not yet attach a DNS-derived hostname to the flow, so domain rules need a separate TTL-bound DNS association before they can be enforced by this hook. Also, the bridge is not yet started by a live VPN service: the local SOCKS5 relay and end-to-end tunnel lifecycle remain separate blockers. Therefore this native callback is now implemented in the source/build pipeline, but global per-app firewall protection is not yet active on the phone.
