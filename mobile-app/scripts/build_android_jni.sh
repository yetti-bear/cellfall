#!/usr/bin/env bash
set -euo pipefail

# Cross-compiles Rust `mesh-ffi` (`libmesh_ffi.so`) across Android NDK ABIs for Google Play AAB packaging.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MOBILE_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${MOBILE_DIR}/.." && pwd)"
JNI_OUT="${MOBILE_DIR}/android/app/src/main/jniLibs"

if ! command -v cargo-ndk >/dev/null 2>&1; then
  echo "Installing cargo-ndk..."
  cargo install cargo-ndk
fi

rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android

echo "Building CellFall™ libmesh_ffi.so for arm64-v8a, armeabi-v7a, and x86_64..."
cargo ndk \
  --manifest-path "${REPO_ROOT}/Cargo.toml" \
  -t arm64-v8a \
  -t armeabi-v7a \
  -t x86_64 \
  -o "${JNI_OUT}" \
  build --release -p mesh-ffi

echo "PASS: Android JNI libraries staged under ${JNI_OUT}"
