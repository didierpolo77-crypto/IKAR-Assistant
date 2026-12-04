#!/usr/bin/env bash
set -euo pipefail
VERSION="2.20.0"
URL="https://github.com/heiher/hev-socks5-tunnel/releases/download/${VERSION}/hev-socks5-tunnel.aar"
EXPECTED_SHA256="ae8a2e96b80b4eccccd037805a4bb4a278090c89dbcae8bc6fcb7634e9a255b9"
DEST="app/libs/hev-socks5-tunnel.aar"
mkdir -p app/libs
curl --fail --location --retry 3 --output "$DEST" "$URL"
echo "$EXPECTED_SHA256  $DEST" | sha256sum --check --status
unzip -l "$DEST" | grep -q 'jni/armeabi-v7a/libhev-socks5-tunnel.so'
unzip -p "$DEST" classes.jar > /tmp/hev-socks5-tunnel-classes.jar
jar tf /tmp/hev-socks5-tunnel-classes.jar | grep -qx 'hev/htproxy/TProxyService.class'
echo "HevSocks5Tunnel $VERSION AAR verified for armeabi-v7a."
