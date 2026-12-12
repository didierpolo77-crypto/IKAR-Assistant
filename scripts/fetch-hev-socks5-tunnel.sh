#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
bash "$ROOT/scripts/build-hev-ikar-android-armv7.sh"
DEST="$ROOT/app/libs/hev-socks5-tunnel.aar"
unzip -l "$DEST" | grep -q 'jni/armeabi-v7a/libhev-socks5-tunnel.so'
unzip -p "$DEST" classes.jar > /tmp/hev-socks5-tunnel-classes.jar
jar tf /tmp/hev-socks5-tunnel-classes.jar | grep -qx 'hev/htproxy/TProxyService.class'
echo "IKAR-patched Hev 2.20.0 AAR built and packaged for armeabi-v7a."
