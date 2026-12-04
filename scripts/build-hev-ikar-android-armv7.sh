#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "\${BASH_SOURCE[0]}")/.." && pwd)"
HEV_TAG="2.20.0"
HEV_COMMIT="75dbc1e9ace6c70d3d1b94df7c283efe1de7effc"
HEV_AAR_URL="https://github.com/heiher/hev-socks5-tunnel/releases/download/\${HEV_TAG}/hev-socks5-tunnel.aar"
HEV_AAR_SHA256="ae8a2e96b80b4eccccd037805a4bb4a278090c89dbcae8bc6fcb7634e9a255b9"
NDK="\${ANDROID_NDK_HOME:-\${ANDROID_HOME:?ANDROID_HOME is required}/ndk/27.2.12479018}"
WORK="/tmp/ikar-hev-build"
SOURCE="\${WORK}/hev-socks5-tunnel"
ORIGINAL_AAR="\${WORK}/hev-upstream.aar"
LIBS_OUT="\${WORK}/libs"
AAR_DIR="\${WORK}/aar"
rm -rf "$WORK"
mkdir -p "$WORK" "$ROOT/app/libs"
git clone --quiet --branch "$HEV_TAG" --depth 1 --recurse-submodules https://github.com/heiher/hev-socks5-tunnel.git "$SOURCE"
ACTUAL_COMMIT="$(git -C "$SOURCE" rev-parse HEAD)"
if [[ "$ACTUAL_COMMIT" != "$HEV_COMMIT" ]]; then
  echo "Unexpected Hev source commit: $ACTUAL_COMMIT" >&2
  exit 1
fi
git -C "$SOURCE" submodule update --init --recursive
ln -s "$SOURCE" /tmp/ikar-hev-src
trap 'rm -f /tmp/ikar-hev-src' EXIT
python3 "$ROOT/scripts/patch-hev-original-flow.py"
curl --fail --location --retry 3 --output "$ORIGINAL_AAR" "$HEV_AAR_URL"
echo "$HEV_AAR_SHA256  $ORIGINAL_AAR" | sha256sum --check --status
"$NDK/ndk-build" \
  NDK_PROJECT_PATH="$SOURCE" \
  APP_BUILD_SCRIPT="$SOURCE/Android.mk" \
  NDK_APPLICATION_MK="$SOURCE/Application.mk" \
  NDK_OUT="\${WORK}/obj" \
  NDK_LIBS_OUT="$LIBS_OUT" \
  APP_ABI=armeabi-v7a APP_PLATFORM=android-29 -j2
CUSTOM_SO="\${LIBS_OUT}/armeabi-v7a/libhev-socks5-tunnel.so"
test -s "$CUSTOM_SO"
mkdir -p "$AAR_DIR"
unzip -q "$ORIGINAL_AAR" -d "$AAR_DIR"
mkdir -p "$AAR_DIR/jni/armeabi-v7a"
cp "$CUSTOM_SO" "$AAR_DIR/jni/armeabi-v7a/libhev-socks5-tunnel.so"
rm -f "$ROOT/app/libs/hev-socks5-tunnel.aar"
(cd "$AAR_DIR" && zip -q -r "$ROOT/app/libs/hev-socks5-tunnel.aar" .)
test -s "$ROOT/app/libs/hev-socks5-tunnel.aar"
sha256sum "$ROOT/app/libs/hev-socks5-tunnel.aar"
echo "Built IKAR-patched Hev \${HEV_TAG} for armeabi-v7a from \${HEV_COMMIT}."
