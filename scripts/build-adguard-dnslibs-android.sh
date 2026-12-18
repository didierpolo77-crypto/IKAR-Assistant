#!/usr/bin/env bash
set -euo pipefail

# Build the pinned AdGuard DnsLibs Android AAR for IKAR's ARMv7 target.
# The upstream project builds native dependencies through Conan, so this is
# intentionally a source build; no unverified binary is downloaded.
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="${RUNNER_TEMP:-/tmp}/ikar-dnslibs"
TAG="v2.11.2"
ANDROID_SDK_ROOT="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-}}"
: "${ANDROID_SDK_ROOT:?ANDROID_SDK_ROOT/ANDROID_HOME must point to the Android SDK}"

rm -rf "$WORK"
git clone --depth 1 --branch "$TAG" https://github.com/AdguardTeam/DnsLibs.git "$WORK"

python3 -m venv "$WORK/venv"
source "$WORK/venv/bin/activate"
python -m pip install --upgrade pip
python -m pip install "conan==2.0.5" "pyyaml==6.0.3"

ANDROID_NDK="$ANDROID_SDK_ROOT/ndk/29.0.14206865"
ANDROID_CMAKE="$ANDROID_SDK_ROOT/cmake/3.24.0"
test -d "$ANDROID_NDK"
test -x "$ANDROID_CMAKE/bin/cmake"

PROJECT="$WORK/platform/android/dnsproxy"
cat > "$PROJECT/local.properties" <<EOF
sdk.dir=$ANDROID_SDK_ROOT
ndk.dir=$ANDROID_NDK
cmake.dir=$ANDROID_CMAKE
EOF

# Restrict the AAR to IKAR's supported phone ABI, avoiding unused native ABIs.
python3 - "$WORK/platform/android/dnsproxy/lib/build.gradle" <<'PY'
from pathlib import Path
import sys
p = Path(sys.argv[1])
s = p.read_text()
needle = "    defaultConfig {"
if needle not in s:
    raise SystemExit("AdGuard lib defaultConfig block not found; refusing an unsafe build patch")
replacement = needle + '\n        ndk { abiFilters "armeabi-v7a" }'
if 'abiFilters "armeabi-v7a"' not in s:
    s = s.replace(needle, replacement, 1)
p.write_text(s)
PY

export ANDROID_HOME="$ANDROID_SDK_ROOT"
export ANDROID_SDK_ROOT
export ANDROID_NDK_HOME="$ANDROID_NDK"
export PATH="$WORK/venv/bin:$ANDROID_CMAKE/bin:$PATH"
cd "$PROJECT"
./gradlew --no-daemon --stacktrace :lib:assembleRelease

AAR="$PROJECT/lib/build/outputs/aar/lib-release.aar"
test -s "$AAR" || {
  echo "AdGuard DnsLibs AAR not found at expected path: $AAR" >&2
  find "$PROJECT/lib/build/outputs/aar" -maxdepth 1 -type f -print >&2 || true
  exit 1
}
mkdir -p "$ROOT/app/libs"
cp "$AAR" "$ROOT/app/libs/adguard-dns-libs-v2.11.2.aar"
unzip -Z1 "$ROOT/app/libs/adguard-dns-libs-v2.11.2.aar" | grep -q 'jni/armeabi-v7a/libadguard-dns.so'
echo "Built AdGuard DnsLibs $TAG AAR for armeabi-v7a."
