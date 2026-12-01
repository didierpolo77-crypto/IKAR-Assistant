# IKAR Flutter migration

This directory contains the new Flutter interface for IKAR Assistant. Flutter + Dart is the chosen user-facing interface; the former Jetpack Compose screens are not the target design and must not be carried forward as the app's interface.

## New interface
- Dark/green Material 3 dashboard.
- Eight dedicated module cards: local antivirus, downloads, quarantine, firewall, Web Shield, privacy, notifications, and AI assistant.
- Separate module detail pages and a diagnostic entry point.
- Honest module states: no fake antivirus, firewall, notification, or AI results.
- The Flutter shell is a UI prototype until its Android bridge is connected.

## Android compatibility target
- Android 14, 32-bit ARMv7 (armeabi-v7a).
- Preserve application ID `com.ikar.assistant` and existing app data.
- Keep Android permissions, foreground services, notification listener, VPN service, secure storage, Room database, and YARA JNI in native Android/Kotlin/C++.
- Use Dart for all user-facing screens, navigation, state, and application orchestration.
- The old Compose presentation is temporary migration source only; it must not remain accessible as a user-facing fallback in the completed app.

## Integration plan
1. Validate the Flutter UI shell with Flutter stable, widget tests, and Android tooling.
2. Add a Flutter Android host while preserving the existing native security and assistant components.
3. Define typed MethodChannel and EventChannel contracts for scanner, quarantine, notification status, network status, permissions, chat, and voice.
4. Move feature behavior out of Compose callbacks into native services/repositories and expose tested contracts to Dart.
5. Switch the launcher to Flutter and verify the new interface on the ARMv7 Android target.
6. Retire the old Compose screens after each feature has a verified Flutter route; do not use the old interface as a rollback screen.

This prototype is not yet a standalone, fully integrated APK and must not be represented as a completed migration.
