# Flutter ↔ Android bridge contract

Status: partially implemented. The read-only MethodChannel methods listed in the first integration slice are implemented; scan, quarantine, firewall controls, events, chat, and voice remain pending.

The Flutter application is the only user-facing interface on the migration branch. `MainActivity` is now a `FlutterActivity` and the launcher manifest points to it. Kotlin remains an implementation layer for Android permissions, services, storage, and native security engines; it must not expose the former Compose screens as a fallback.

## Channel names

- MethodChannel: `com.ikar.assistant/native`
- EventChannel: `com.ikar.assistant/events`

All method replies use a stable envelope:
- success: `{ "ok": true, "data": { ... } }`
- failure: `{ "ok": false, "error": { "code": "...", "message": "..." } }`

The bridge must validate all arguments, return typed errors, and never report a protection feature as active unless Android confirms the underlying service state.

## First integration slice

### Read-only capability and status methods — implemented in the first slice

- `getDeviceInfo()`: Android SDK, ABI, app version; no personal identifiers.
- `getSecurityCapabilities()`: YARA library availability, active ruleset metadata, supported scan capabilities.
- `getFirewallStatus()`: VPN consent, service running state, DNS counters, known limitations.
- `getNotificationAccessStatus()`: whether the user granted Notification Listener access.
- `getUsageAccessStatus()`: whether Usage Access is granted.\n\nThese calls use the envelope documented above. Flutter's Diagnostic page displays device and security capability results; other module routes are not yet connected.

### User-initiated operations — pending

- `scanDocument({uri, enrichOnline})`: scan only a Storage Access Framework URI selected or authorized by the user; return SHA-256, engine names, verdict, and limitations.
- `listQuarantine()`: return metadata only.
- `quarantineDocument({uri, expectedSha256})`: create an encrypted quarantine copy. Do not remove the original in this first Flutter slice.
- `restoreQuarantine({id, destinationTreeUri})`: restore through a user-selected SAF destination and verify the restored digest.
- `queryRecentAppNetworkUsage({days})`: return Android UsageStats-derived records only when Usage Access is granted.

### Explicit Android settings / consent — settings shortcuts implemented; VPN consent flow pending

- `openNotificationAccessSettings()`
- `openUsageAccessSettings()`
- `requestFirewallConsent()`: launch the Android VPN consent flow. Never start a VPN silently.
- `startDnsFirewall()` and `stopDnsFirewall()`: only after consent and only report running after service confirmation.

## EventChannel events

- `firewallStatusChanged`
- `scanProgress`
- `scanCompleted`
- `quarantineChanged`
- `notificationAccessChanged`

Events must be small, versioned, and must not stream notification contents or other sensitive app data into Flutter by default.

## Safety and compatibility rules

- Preserve package ID `com.ikar.assistant`, existing Room database, Android Keystore aliases, quarantine files, user preferences, notification listener, VPN service, and ARMv7 YARA JNI library.
- Use SAF content URIs and ContentResolver; never pass arbitrary filesystem paths from Dart.
- A scan result is not equivalent to continuous real-time protection.
- DNS filtering is not HTTPS decryption and cannot claim universal app-level download blocking.
- UsageStats is not a packet-level per-app firewall.
- Do not delete an original file based on a heuristic or without an explicit, verified SHA-256 confirmation.
- Do not display "protected", "blocked", "clean", or "active" unless the native layer supplies evidence for that exact state.
- Add unit tests for argument validation and native results, plus integration tests on Android 14 ARMv7 before exposing a control in the Flutter UI.

## Rollout sequence

1. Add Flutter Android embedding and a new Flutter launcher activity on the migration branch.
2. Implement read-only capability/status calls and verify Android build.
3. Add SAF file scanning and quarantine calls; test digest and failure cases.
4. Add consent-based firewall and notification settings/events.
5. Connect assistant chat and voice after their native APIs have stable request/response contracts.
6. Retire the old Compose presentation only after the Flutter routes cover all required user workflows. It must never be shown to users as a fallback screen.
