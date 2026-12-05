# IKAR antivirus hardening — validation notes

## Implemented in this branch

- Encrypted recovery copies use Android Keystore AES-GCM, per-file and total vault bounds, stored SHA-256 metadata, authenticated decryption, and restore to a new user-selected document.
- Antivirus verdicts distinguish exact SHA-256 intelligence matches, YARA matches, URLhaus hash indicators, malformed inputs, and partial coverage when native libyara is unavailable. No-match results are not presented as proof of safety.
- APK static triage reads the manifest component declarations and reports exported activities, services, receivers, or providers that have no dedicated permission. This is a review signal, not a malware verdict.
- Folder snapshot audits classify suspicious extensions and unusually large change bursts. The policy is heuristic and cannot identify the responsible app or confirm encryption.

## Platform limits

Android's app sandbox and scoped-storage permissions prevent IKAR from universally intercepting writes by other apps, scanning other apps' private data, or silently quarantining installed packages. The shared MediaStore observer is best-effort and foreground-scoped; folder snapshots require the user to grant access. These features are not kernel-level ransomware blocking or guaranteed real-time protection.

## CI checks

The Android workflow runs Flutter analysis and widget tests, Kotlin/Android unit tests, builds official libyara and the Hev JNI bridge for ARMv7, builds the debug APK, and verifies both native ARMv7 libraries are packaged. Passing CI does not replace installation and functional testing on the target Infinix device.

## Protection preferences

The Flutter settings screen stores the selected protection profile, alert categories, sound/vibration/voice preferences, and scan-frequency preference in Android SharedPreferences. Balanced schedules one daily installed-app scan; Reinforced and Strict schedule scans every 12 hours; On demand disables periodic scans but the user can still start a manual scan. Periodic scans require a battery that is not low, but no longer wait for the charger. The profile presets do not bypass Android permissions or automatically enable VPN/firewall services. Voice announcements remain a stored preference and are not yet connected to a TTS event pipeline. Installed-app scan notifications currently consume the high/moderate categories; critical/info categories still need module-specific event sources.
