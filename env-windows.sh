# Source from Git Bash before building or running eval scripts on Windows:
#   source ./env-windows.sh
# See BUILDING.md for why each line is needed.
SC="$HOME/.rustup/toolchains/stable-x86_64-pc-windows-gnu/lib/rustlib/x86_64-pc-windows-gnu/bin/self-contained"
export PATH="$HOME/.cargo/bin:$HOME/.cargo/tools/bin:$SC:$PATH"
export SAKSHI_CLANG="$LOCALAPPDATA/Android/Sdk/ndk/27.1.12297006/toolchains/llvm/prebuilt/windows-x86_64/bin/clang.exe"
export ANDROID_NDK_HOME="$LOCALAPPDATA/Android/Sdk/ndk/27.1.12297006"
export REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# Git Bash rewrites /sdcard/... arguments to adb unless this is set.
export MSYS_NO_PATHCONV=1
# If an emulator is also attached, pick the phone: export ANDROID_SERIAL=<serial from adb devices>
