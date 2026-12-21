#!/bin/bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT/engine"

PROFILE="${PROFILE:-release}"
FLAG=""
if [[ "$PROFILE" == "release" ]]; then
  FLAG="--release"
fi

cargo build -p aether-cli -p aether-ffi $FLAG

mkdir -p "$ROOT/dist"
cp "target/${PROFILE}/aether" "$ROOT/dist/aether"

if [[ "${BUILD_IOS:-0}" == "1" ]]; then
  cargo build -p aether-ffi --target aarch64-apple-ios-sim $FLAG
  cargo build -p aether-ffi --target aarch64-apple-ios $FLAG
  mkdir -p "$ROOT/dist/ios-sim" "$ROOT/dist/ios"
  cp "target/aarch64-apple-ios-sim/${PROFILE}/libaether_ffi.a" "$ROOT/dist/ios-sim/"
  cp "target/aarch64-apple-ios/${PROFILE}/libaether_ffi.a" "$ROOT/dist/ios/"
fi
