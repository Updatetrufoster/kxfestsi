#!/usr/bin/env bash
# build.sh -- mint a fresh VM, then build. Two modes:
#   ./build.sh host     -> native build + run self-test (verifies logic)
#   ./build.sh ndk       -> arm64 Android .so via NDK (set ANDROID_NDK_HOME)
#   ./build.sh cross     -> arm64 Linux .so via aarch64-linux-gnu- (demo)
set -e
cd "$(dirname "$0")"
MODE="${1:-host}"

echo "==> minting a fresh VM (randomized opcodes + encrypted bytecode)"
python3 tools/gen_vm.py

rm -rf build && mkdir build

case "$MODE" in
  host)
    cmake -S . -B build -G Ninja >/dev/null
    cmake --build build >/dev/null
    strip build/selftest
    echo "==> baking exec-segment CRC"
    python3 tools/patch_text_crc.py build/selftest
    echo "==> running self-test"
    ./build/selftest
    ;;
  cross)
    cmake -S . -B build -G Ninja \
      -DCMAKE_C_COMPILER=aarch64-linux-gnu-gcc \
      -DCMAKE_SYSTEM_NAME=Linux -DCMAKE_SYSTEM_PROCESSOR=aarch64 >/dev/null
    cmake --build build >/dev/null
    aarch64-linux-gnu-strip build/libguard.so
    python3 tools/patch_text_crc.py build/libguard.so
    echo "==> stripped + CRC-baked arm64 .so:"; file build/libguard.so
    ;;
  ndk)
    : "${ANDROID_NDK_HOME:?set ANDROID_NDK_HOME to your NDK path}"
    cmake -S . -B build -G Ninja \
      -DCMAKE_TOOLCHAIN_FILE="$ANDROID_NDK_HOME/build/cmake/android.toolchain.cmake" \
      -DANDROID_ABI=arm64-v8a -DANDROID_PLATFORM=android-24 >/dev/null
    cmake --build build >/dev/null
    "$ANDROID_NDK_HOME"/toolchains/llvm/prebuilt/*/bin/llvm-strip build/libguard.so
    python3 tools/patch_text_crc.py build/libguard.so
    echo "==> arm64-v8a .so ready (CRC baked):"; file build/libguard.so
    ;;
  *) echo "usage: $0 {host|cross|ndk}"; exit 1;;
esac
