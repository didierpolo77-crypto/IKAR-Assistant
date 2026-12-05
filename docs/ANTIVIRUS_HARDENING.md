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


## YARA Forge Full archive handling

- The release ZIP is streamed to an app-private temporary file while SHA-256 is calculated; the complete binary archive is not held in the ARM32 Java heap.
- The archive is checked against GitHub's published size and SHA-256 digest before extraction.
- Rule files are extracted with fixed-size buffers and canonical-path checks. There is no per-rule-file size limit and no YARA rule-count cap.
- Defensive resource ceilings remain for device safety: 64 MiB compressed archive, 512 MiB total expanded archive, and 100,000 ZIP entries. These are storage/ZIP-bomb safeguards, not rule-count limits. The existing active rule set is not replaced unless libyara validates the complete staging directory.
- The temporary archive is deleted after extraction or on a failed download/hash check. CI success still does not establish that the current release can be downloaded and compiled on the Infinix; that requires device validation.
