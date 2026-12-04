#!/bin/sh
# Usage: ./make-module.sh <proxy-ca.der|proxy-ca.pem> [output.zip]
# Builds a flashable Magisk module that keeps the given CA in the system trust store across reboots.
set -eu
CA=${1:?usage: make-module.sh <ca.der|ca.pem> [out.zip]}
OUT=${2:-proxy-ca-system-store.zip}
case "$OUT" in /*) ;; *) OUT="$PWD/$OUT" ;; esac   # absolute path, since we cd below
HERE=$(cd "$(dirname "$0")" && pwd)
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
cp "$HERE/module.prop" "$HERE/service.sh" "$W/"; mkdir "$W/certs"
if openssl x509 -inform DER -in "$CA" -noout 2>/dev/null; then FORM=DER; else FORM=PEM; fi
H=$(openssl x509 -inform "$FORM" -in "$CA" -noout -subject_hash_old)
openssl x509 -inform "$FORM" -in "$CA" -outform PEM -out "$W/certs/$H.0"
echo "CA subject_hash_old=$H, SHA-256=$(openssl x509 -inform "$FORM" -in "$CA" -noout -fingerprint -sha256 | cut -d= -f2)"
(cd "$W" && zip -qr "$OUT" .)
echo "Built $OUT  (flash with the Magisk app, or: adb push + magisk --install-module)"
