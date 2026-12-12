# Building and reproducing

Everything below was run on 2026-12-12 on a Windows 11 laptop (Intel Core
Ultra 7 258V) with a Samsung SM-S948B (Android 17, API 37) over USB.

## Toolchain (Windows)

- Rust 1.100.1, host `x86_64-pc-windows-gnu` (no Visual Studio needed),
  installed with `rustup-init.exe -y --default-host x86_64-pc-windows-gnu
  --profile minimal -c clippy -c rustfmt`.
- That toolchain ships `dlltool` but no assembler, so crates that use
  `raw-dylib` (getrandom 0.3+, windows-sys/windows-link) fail to link. Two
  workarounds are installed outside the repo:
  1. `%USERPROFILE%\.cargo\config.toml`:
     `[target.x86_64-pc-windows-gnu] rustflags = ["--cfg", 'getrandom_backend="windows_legacy"']`
  2. An assembler for the toolchain's own GNU `dlltool`:
     `%USERPROFILE%\.cargo\tools\as-shim` builds `as.exe`, a shim that
     forwards to the Android NDK's clang
     (`--target=x86_64-w64-windows-gnu -c -x assembler`). It is copied next
     to `dlltool.exe` in
     `~/.rustup/toolchains/stable-x86_64-pc-windows-gnu/lib/rustlib/x86_64-pc-windows-gnu/bin/self-contained/`
     (dlltool only looks there; a toolchain update removes it), that folder
     is put on PATH, and `SAKSHI_CLANG` points at
     `...\ndk\27.1.12297006\toolchains\llvm\prebuilt\windows-x86_64\bin\clang.exe`.
     An earlier shim that replaced dlltool with `llvm-dlltool` built
     binaries but made `btleplug` crash (segfault) on its first WinRT call;
     it is kept only as `dlltool-llvm-shim.exe` and is not used.
  On Linux or macOS neither is needed.
- Android: SDK with platform 37.2 (AGP downloads it), NDK 27.1, JDK 25,
  `rustup target add aarch64-linux-android`, `cargo install cargo-ndk`.

On Windows, run everything below from Git Bash after `source ./env-windows.sh`.

## Core, CLI, tests

    cargo test --workspace --release      # 45 tests
    cargo clippy --workspace --all-targets -- -D warnings
    cargo run --release                   # narrated demo with sizes
    cargo run --release -- verify PROOF.bin --anchors anchors.txt

## Android app

    android/build-rust.sh                 # libsakshi_ffi.so + Kotlin bindings
    cd android && ./gradlew assembleDebug
    adb install -r app/build/outputs/apk/debug/app-debug.apk

The Gradle wrapper could not download its distribution from this laptop
(Java timed out following the services.gradle.org redirect while curl
worked); the verified zip was placed in `~/.gradle/wrapper/dists` by hand.

## Evaluation

See `eval/README.md`. Raw CSVs are in `eval/results/`; `python
eval/analyze.py` regenerates every table from them.
