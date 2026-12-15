# IKAR — Project Rules and Active Scope

Last updated: 2026-12-15

This document is the source of truth for future IKAR development and release decisions.

## 1. Canonical development line

- Use `feature/base44-secure-device-pairing-2026-12-12` (the current head of PR #28) as the single working reference for the current integration line.
- Its intended ancestry is PR #26 -> PR #27 -> PR #28.
- Do not build a release by combining every repository branch.
- Do not merge parallel or older branches automatically. Inspect their commits and diffs, then selectively port only verified, still-required changes.
- Do not switch the release source branch without recording the reason and verifying the complete feature set.
- Keep `main` unchanged until an explicitly reviewed and tested merge is approved.

## 2. Active product scope

Keep and develop these capabilities when present and verified:
- YARA Forge Full, with progressive/streamed handling, no arbitrary rule-count or file-size caps, deduplication, offline retention, and truthful imported-rule counts and update timestamps.
- Smart Scan of user-accessible shared storage, with clear permission handling and honest coverage reporting.
- Threat remediation: quarantine, restore, scan history, and reports.
- Background protection within Android's actual lifecycle and permission limits.
- Web Shield and firewall, with clear disclosure of Android platform limitations and explicit user consent for any local VPN-based filtering.
- Public intelligence sources currently selected by the project: Aprensec, TweetFeed reports (treated as unverified community signals), and CISA KEV (vulnerability intelligence, not malware signatures).
- Base44 as the supervision dashboard/backend integration; do not reintroduce Firebase.

## 3. Retired integrations and features

Do not add, reactivate, or use these as active data sources in new development:
- Firebase
- Abuse.ch integrations
- MalwareBazaar
- ThreatFox

This is a scope decision, not permission to delete historical code or branches. Preserve history. Remove or disable old code only after checking dependencies, build impact, and obtaining explicit approval where deletion is involved.

## 4. Android security and honesty requirements

- Target the user's Android 14 ARMv7 device: include `armeabi-v7a` in release builds.
- Produce a signed release APK and verify its package identity, signature, ABI, and installability before calling it deliverable.
- Never claim universal protection of third-party browser HTTPS traffic without a technically valid interception mechanism and required Android consent.
- Without a local VPN or equivalent supported mechanism, Web Shield cannot inspect every URL/HTTPS connection from every external app. Use supported link-sharing/intent flows and clearly report coverage.
- Do not claim real-time file scanning of all app-private storage; Android sandboxing prevents that access.
- Do not display simulated security status, fake scan results, or fabricated telemetry as real device data.

## 5. Stability and release gates

- Treat the app-wide unresponsive state (ANR) as a release-blocking defect.
- Diagnose using current-branch source and device/CI logs; do not assume an old branch's fix applies.
- Keep expensive initialization, scanning, database work, and network operations off the UI thread.
- Add bounded work, cancellation, error isolation, and useful diagnostics.
- Before a release, validate startup/navigation, Smart Scan, YARA loading and matching (including EICAR test), quarantine/restore, background work, Web Shield, firewall, Base44 pairing/telemetry, and ARMv7 signed packaging.
- Report exactly which checks passed, failed, or were not run. A successful build alone does not prove the app is stable or all protections work.

## 6. Branch hygiene

- Do not use all branches indiscriminately.
- Do not delete, close, rewrite, or force-update historical branches/PRs as routine cleanup.
- For every proposed change from another branch, record its source, purpose, files/commits to port, and tests.
- Keep one canonical integration line and create focused feature/fix branches only when needed; merge them back only after review and tests.
- Update this document whenever the user explicitly changes the active product scope.

## 7. Retired integration handling

- Historical source files and local data may remain in the repository for traceability, but must not be called by active scanning, Web Shield, firewall, dashboard, or update flows.
- Cancel persisted WorkManager jobs for retired feeds when the app starts; do not rely only on removing future scheduling calls.
- Active domain blocking must use explicit user-defined rules or a currently approved source. Do not treat dormant legacy feed rows as active threat intelligence.
- Current approved catalogue display: YARA Forge Full; Aprensec; TweetFeed community reports (unverified); CISA KEV vulnerability records.
