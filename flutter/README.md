# IKAR Flutter migration

This directory contains the first Flutter UI shell. It is separate from the existing Android application until the Flutter toolchain and platform integration are validated.

## Current scope
- Dark/green Material 3 dashboard.
- Eight security and assistant module cards.
- Module detail pages and diagnostic placeholder.
- Honest module states; no fake antivirus, firewall, notification, or AI results.
- No Android permissions or native actions are requested by this prototype.

## Android compatibility target
- Android 14, 32-bit ARMv7 (armeabi-v7a).
- Preserve application ID com.ikar.assistant and existing app data.
- Keep privileged Android capabilities in Kotlin; keep native YARA in C/C++ and JNI.
- Use Dart for presentation, navigation, state, and application orchestration.

## Integration plan
1. Validate the UI shell with Flutter stable and Android SDK.
2. Add the Flutter Android host in a dedicated migration commit; do not replace the current Android entry point yet.
3. Define typed MethodChannel and EventChannel contracts for scanner, quarantine, notification status, network status, and permissions.
4. Add integration tests and verify ARMv7 native libraries are packaged.
5. Switch the launcher activity only after parity tests pass; keep rollback to the existing native UI.

This prototype is not yet a standalone APK and must not be represented as a completed migration.
