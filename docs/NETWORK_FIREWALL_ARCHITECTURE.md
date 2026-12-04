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
