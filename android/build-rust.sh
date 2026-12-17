#!/usr/bin/env bash
# Build the Rust core for Android and generate the Kotlin bindings.
# Needs: rustup target aarch64-linux-android, cargo-ndk, ANDROID_NDK_HOME.
set -euo pipefail
# Git Bash: pass Windows-style paths to cargo-ndk and uniffi (pwd -W).
here="$(cd "$(dirname "$0")" && (pwd -W 2>/dev/null || pwd))"
root="$here/.."
cd "$root"
cargo ndk -t arm64-v8a -P 33 -o "$here/app/src/main/jniLibs" build --release -p sakshi-ffi
cargo run --quiet -p sakshi-ffi --features bindgen --bin uniffi-bindgen -- \
  generate --library target/aarch64-linux-android/release/libsakshi_ffi.so \
  --language kotlin --out-dir "$here/app/src/main/java" --no-format
ls -la "$here/app/src/main/jniLibs/arm64-v8a"
