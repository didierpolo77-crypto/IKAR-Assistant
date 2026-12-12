# Persistent Android APK signing for IKAR

The release workflow intentionally refuses to publish an unsigned APK. Create one permanent upload key and keep it for every future IKAR release. Never commit the keystore or its passwords to the repository.

## 1. Create the keystore on the Android phone (Termux)

Install a JDK in Termux, then run:

```sh
pkg update
pkg install openjdk-17
mkdir -p ~/ikar-signing
cd ~/ikar-signing
keytool -genkeypair -v -keystore ikar-release.jks -alias ikar-release -keyalg RSA -keysize 2048 -validity 10000
```

Choose strong passwords and keep them safe. For the certificate identity prompts, you can use generic project details; they do not need to be personal.

Encode the keystore for the GitHub secret:

```sh
base64 -w 0 ikar-release.jks > ikar-release-base64.txt
```

Open the text file and copy its entire single-line content. Do not send the keystore or passwords in a chat and do not upload them as repository files.

## 2. Add four repository Actions secrets

In the GitHub repository, open **Settings → Secrets and variables → Actions → New repository secret**. Add:

| Secret name | Value |
|---|---|
| `ANDROID_KEYSTORE_BASE64` | Entire content of `ikar-release-base64.txt` |
| `ANDROID_KEYSTORE_PASSWORD` | Password chosen for the keystore |
| `ANDROID_KEY_ALIAS` | `ikar-release` |
| `ANDROID_KEY_PASSWORD` | Password chosen for the key (may be the same as the keystore password) |

Do not put these values in workflow YAML, source code, issues, pull requests, or chat messages.

## 3. Build and verify

After all four secrets are saved, run the **IKAR Android ARMv7 build** workflow using **Actions → IKAR Android ARMv7 build → Run workflow** on branch `feature/ikar-apk-signing`, or push/merge the pull request.

The workflow restores the same keystore, signs the release APK, verifies its signature and package ID, checks the ARMv7 YARA and Hev libraries, and uploads the artifact named `ikar-android-armv7-signed-release`.

The Android version code is derived from the GitHub Actions run number (starting above 70), so later workflow runs have increasing version codes. Keep the same keystore forever: replacing it later will prevent in-place updates from the APK signed with this key.

## Important

- The old app has already been uninstalled, so the new signing key can establish the new installation identity.
- Keep at least two secure backups of `ikar-release.jks` and its passwords. Losing the key means future APKs signed with a different key cannot update this installation.
- This signing setup does not recover data that was deleted when the previous app was uninstalled.
