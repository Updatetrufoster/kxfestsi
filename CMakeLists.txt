cmake_minimum_required(VERSION 3.16)
project(vmp_arm64_kit C)

set(CMAKE_C_STANDARD 11)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()

# --- Optional OLLVM obfuscation -------------------------------------------
# Point CMAKE_C_COMPILER at your OLLVM clang, then enable ONE flavor.
#
#   Hikari:   cmake -S . -B build -G Ninja \
#               -DCMAKE_C_COMPILER=/path/to/hikari/bin/clang -DUSE_HIKARI=ON
#   generic:  -DUSE_OLLVM=ON   (legacy -fla/-sub/-bcf naming)
#
# USE_HIKARI turns on Hikari's module-wide passes AND enables the per-function
# annotations in src/obf.h (so you can flatten just the hot/critical functions
# instead of the whole library -- flattening everything is slow + huge).
option(USE_OLLVM  "Enable generic OLLVM passes (-fla/-sub/-bcf)" OFF)
option(USE_HIKARI "Enable Hikari passes + per-function annotations" OFF)

if(USE_HIKARI)
  # Module-wide Hikari switches. Comment out any you don't want globally and
  # rely on the src/obf.h annotations for selective, per-function control.
  add_compile_options(
    -mllvm -enable-cffobf     # control-flow flattening
    -mllvm -enable-subobf     # instruction substitution
    -mllvm -enable-bcfobf     # bogus control flow
    -mllvm -enable-splitobf   # basic-block splitting
    -mllvm -enable-strcry     # string (constant char array) encryption
    -mllvm -enable-indibran   # indirect branching
    # -mllvm -enable-antihook # anti-hook (inline/PLT) -- test on device first
    # -mllvm -enable-adb      # anti-debug -- kit already has its own; avoid double
  )
  add_compile_definitions(USE_HIKARI=1)
elseif(USE_OLLVM)
  add_compile_options(
    -mllvm -fla        # control-flow flattening
    -mllvm -sub        # instruction substitution
    -mllvm -bcf        # bogus control flow
  )
endif()

add_compile_options(-fvisibility=hidden -ffunction-sections -fdata-sections -O2)
add_link_options(-Wl,--gc-sections)

set(CORE src/vm.c src/aes.c src/protect.c src/jni_bridge.c)

# Shared library (this is what ships in your APK: libguard.so)
add_library(guard SHARED ${CORE})
set_target_properties(guard PROPERTIES OUTPUT_NAME guard)

# Standalone self-test (host only; proves the virtualized logic is correct)
add_executable(selftest ${CORE} src/main.c)
