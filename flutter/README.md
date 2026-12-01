# IKAR Flutter migration

This directory contains the Flutter + Dart application and is the sole user-facing UI target. The former Jetpack Compose launcher has been replaced on this migration branch by a FlutterActivity. Compose is no longer configured as an app UI dependency.

## Current migration slice
- Flutter dark/green Material 3 dashboard and eight module cards.
- Android Gradle Flutter embedding configured; `.MainActivity` now extends `FlutterActivity` and is the manifest launcher.
- Native startup for YARA Forge, MalwareBazaar synchronization, emergency screen protection, and shared-storage behavior monitoring is preserved.
- MethodChannel `com.ikar.assistant/native` implements read-only device, security-capability, firewall, notification-access, and Usage Access status calls, plus links to the relevant Android settings.
- Flutter diagnostics reads the device and security capability data from that channel.
- The Android native services remain implementation components, not a second user interface.

## Android compatibility target
- Android 14, 32-bit ARMv7 (armeabi-v7a).
- Preserve application ID `com.ikar.assistant` and existing app data.
- Keep Android permissions, foreground services, notification listener, VPN service, secure storage, Room database, and YARA JNI in native Android/Kotlin/C++.
- Use Dart for all user-facing screens, navigation, state, and application orchestration.
- No Compose launcher or Compose fallback is retained in this branch.

## Remaining integration
1. Validate the combined Flutter + Android Gradle build and ARMv7 APK in CI.
2. Add SAF document scanning and encrypted quarantine MethodChannel calls, with digest and restore tests.
3. Add consent-based VPN controls and notification status/events to Flutter.
4. Connect the assistant chat, local memory, voice input/output, reminders, and floating bubble.
5. Replace placeholder module pages with verified workflows and test on Android 14 ARMv7.

The Flutter launcher and read-only bridge are implemented in source, but the combined APK build and physical-device behavior are not yet validated. Do not treat modules without a connected workflow as operational.
