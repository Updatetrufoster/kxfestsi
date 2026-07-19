# vmp-arm64-kit — ELF/arm64 code-virtualization hardening kit

A small, **fully working** template for hardening **your own** arm64 native
code (Android JNI `.so` or Linux ELF). It shows how to combine the techniques
that actually raise reverse-engineering cost, layered defense-in-depth:

| Layer | File | What it does |
|-------|------|--------------|
| **Code virtualization (VMP)** | `tools/gen_vm.py`, `src/vm.c` | Turns a sensitive routine (here a license check) into **randomized bytecode** run by a tiny interpreter. Opcodes, aliases, junk, AES key + nonce are re-randomized every build. |
| **Handler polymorphism** | `tools/gen_vm.py` | Each op gets **1–3 random opcode aliases** per build via a 256-entry `OP_MAP`; unused bytes trap. A disassembler can't assume "byte X == ADD", and it differs every build. |
| **Dead-code / junk injection** | `tools/gen_vm.py` | Random unreachable bytes after unconditional jumps/HALT pollute linear disassembly. |
| **AES-128-CTR bytecode** | `tools/gen_vm.py`, `src/aes.c` | The bytecode is encrypted with **real AES-128-CTR** (validated against OpenSSL), not a rolling XOR. |
| **Integrity-derived key** | `src/protect.c`, `tools/patch_text_crc.py` | The AES key is **never stored in the clear**. At run time it is rebuilt from the module's own **executable-segment CRC** (`dl_iterate_phdr`). Patch any code byte ⇒ CRC changes ⇒ wrong key ⇒ bytecode decrypts to garbage ⇒ the VM denies. Integrity is enforced by *decryption*, not a skippable `if`. |
| **Hardened interpreter** | `src/vm.c` | Fuel limit, PC-bounds checks, register-index masking and buffer-bounded `LOADB` so garbage/tampered bytecode **fails closed fast** instead of hanging or corrupting memory. |
| **Constant / string hiding** | generator | The secret, hash key and target never appear in the `.so` — only encrypted bytecode does. |
| **Anti-debug** | `src/protect.c` | `PTRACE_TRACEME` + `TracerPid` + **parent-process name** + **`/proc/self/maps` frida/injector scan** + **timing** anomaly. Detection keywords are **XOR-obfuscated** (no plaintext `frida`/`gdb` to grep). A frida check is also **folded into the key** so nop-ing one call site isn't enough. Fails **closed**. |
| **Blob integrity** | `src/protect.c` | CRC32 of the bytecode blob vs a build-time constant → a patched blob refuses to run. |
| **Clean exports** | `src/jni_bridge.c` | JNI native registered dynamically via `RegisterNatives` in `JNI_OnLoad`, plus `-fvisibility=hidden`. Only `license_verify` (the guard API) is exported — no `Java_...` / `vm_check` / `anti_debug` symbols to grep. |
| **Compiler obfuscation** | `CMakeLists.txt` | Optional OLLVM/Hikari/Arkari passes (`-fla -sub -bcf`) applied on top of everything. |

> ### Honest scope
> This makes static analysis **much more expensive**, not "impossible." Any
> code that runs can be traced with a debugger/emulator, so treat this as a
> **deterrent for protecting your own software** (license logic, core algos),
> combined with server-side checks for anything that truly matters. There is
> no such thing as a statically-irreversible binary.

## Quick start

```bash
./build.sh host     # native build + run self-test (proves the VM logic)
./build.sh cross    # arm64 Linux .so via aarch64-linux-gnu- (demo)
ANDROID_NDK_HOME=/path/to/ndk ./build.sh ndk   # arm64-v8a Android .so
```

`build.sh` always re-runs `tools/gen_vm.py` first (new VM every build), then
builds → strips → runs `tools/patch_text_crc.py` to bake the executable-segment
CRC. The CRC slot is found by a `VMPCK1__` magic marker, so it survives `strip`
dropping section headers.

Verified on this toolchain:
- host self-test passes (correct key ⇒ 1, others ⇒ 0);
- AES-128 block + CTR match OpenSSL exactly (C and the Python generator);
- arm64 `.so` builds & strips; secret string absent; **no plaintext detection
  strings** (`frida`/`gdb`/…); only `license_verify` exported;
- **real aarch64 run under qemu**: decrypted bytecode matches the host byte-for-byte,
  correct key ⇒ 1, wrong key ⇒ 0;
- corrupting the baked key slot (or any executable byte) yields the wrong key ⇒
  the correct key is rejected (integrity fires).

### Build flags
- `-DVMP_NO_TRACEME` — skip the `PTRACE_TRACEME` self-trace. Needed only when
  testing under **qemu-user / some emulators** (their ptrace emulation makes
  `TRACEME` return -1 and false-positive); leave it **off** for real devices.
- `-DVMP_DIAG` — print which protection stage fired (debugging false positives).
  Never ship a `VMP_DIAG` build.

## Adapting it to YOUR code

1. **Change the secret / routine.** Edit `SECRET` and the pseudo-assembly in
   `tools/gen_vm.py` (registers R0–R7, opcodes LOADI/ADD/MUL/XOR/AND/LOADB/
   CMP/JMP/JZ/JNZ/ADDI/HALT). Keep the Python `ref_hash` in sync with the ASM
   so the baked `TARGET` matches. Add opcodes to both `gen_vm.py` and the
   dispatch loop in `src/vm.c` as needed.
2. **Wire the JNI class.** Set `TARGET_CLASS` and the method signature in
   `src/jni_bridge.c` to your real Java class, e.g.
   `com/yourapp/NativeGuard.verify(String)Z`.
3. **Virtualize more than one function.** Give each its own bytecode blob and
   `vm_check`-style entry. Only virtualize hot-but-critical code — the
   interpreter is ~10–100× slower than native, so keep loops small.

## Adding Hikari (compiler-level obfuscation)

The VM protects *one* routine; Hikari obfuscates the code that runs it (the
interpreter, AES, anti-debug) — that closes the "recover the VM once, script the
rest" attack, so it's the single biggest strength win.

**1. Point the build at your Hikari clang.**
```bash
cmake -S . -B build -G Ninja \
  -DCMAKE_C_COMPILER=/path/to/hikari/bin/clang \
  -DUSE_HIKARI=ON
cmake --build build
```
For an Android NDK build, either set `CMAKE_C_COMPILER` to your Hikari clang or
replace `toolchains/llvm/prebuilt/*/bin/clang` in the NDK with it, then
`-DUSE_HIKARI=ON`.

**2. Module-wide switches** (in `CMakeLists.txt` under `USE_HIKARI`):

| Flag | Effect |
|------|--------|
| `-mllvm -enable-cffobf`   | control-flow flattening |
| `-mllvm -enable-subobf`   | instruction substitution |
| `-mllvm -enable-bcfobf`   | bogus control flow |
| `-mllvm -enable-splitobf` | basic-block splitting |
| `-mllvm -enable-strcry`   | string / const-char-array encryption |
| `-mllvm -enable-indibran` | indirect branching (kills the jump table) |
| `-mllvm -enable-antihook` | anti inline/PLT hook — **test on device**, can false-positive |
| `-mllvm -enable-adb`      | Hikari's own anti-debug — **leave off**, the kit already has one |

You can also use `-mllvm -enable-allobf` to turn everything on at once.

**3. Selective, per-function obfuscation (recommended).** Flattening the whole
library is slow and huge. `src/obf.h` gives annotation macros that Hikari reads
per function; the kit already tags the critical ones:

| Function | Tag | Why |
|----------|-----|-----|
| `license_verify` | `OBF_MAX` (`fla bcf sub split indibr`) | the entry an attacker patches first |
| `anti_debug`, `vm_get_key` | `OBF_MAX` | hide the checks + key-derivation math |
| `vm_check` (interpreter) | `OBF_CORE` (`fla sub split`) | the dispatch loop, but it's hot |
| `aes128_encrypt_block` | `OBF_LITE` (`sub split`) | perf-sensitive, keep it cheap |

Tune by editing the tags. To flatten *only* selected functions, comment out the
module-wide `-mllvm -enable-cffobf` etc. in `CMakeLists.txt` and rely on the
annotations. The macros vanish under a non-Hikari compiler, so the kit still
builds with plain clang/gcc.

> Tip: turn Hikari on **last**. Build + verify with `./build.sh host` first
> (plain compiler) so any logic bug is yours, not the obfuscator's; then flip
> `-DUSE_HIKARI=ON` for the shipped `.so`.

## Hardening further (roadmap)

- **Derive the key from more than code CRC:** mix in device/app signature or a
  server-provided value so the bytecode can't be decrypted offline at all.
- **Breakpoint scanning:** count unexpected arm64 `BRK` (`0xD4200000`) in your
  own `.text` (tune to avoid false positives from compiler-emitted traps).
- **More anti-debug redundancy:** duplicate/inline checks across call sites,
  each folded into a computation rather than a branch.
- **Nested VM** for the most sensitive routine (a VM running inside the VM).
- **Compiler obfuscation:** turn on OLLVM/Arkari (`-DUSE_OLLVM=ON`) so the
  interpreter and anti-debug are themselves flattened — this is the biggest
  single win against the "recover the VM once, script the rest" attack.
- **Strip aggressively:** `llvm-strip --strip-all`, drop RTTI/exceptions,
  `-fno-unwind-tables`.
- **Server-side check** for anything that truly matters — client hardening only
  raises cost, it never guarantees.

## Layout

```
tools/gen_vm.py        # build-time VM minter (aliased opcodes + junk + AES-CTR bytecode)
tools/patch_text_crc.py # post-build: bake the integrity-derived AES key (found via magic marker)
src/vm.h / vm.c        # the hardened interpreter (OP_MAP dispatch, fuel/bounds guards)
src/aes.c / aes.h      # compact AES-128 block (mirrors the Python generator)
src/obf.h              # Hikari per-function annotation macros (OBF_MAX/CORE/LITE)
src/protect.c          # anti-debug + key derivation + blob integrity + license_verify()
src/jni_bridge.c       # dynamic JNI registration (compiled only under NDK)
src/main.c             # host self-test harness (not shipped)
CMakeLists.txt         # host / cross / NDK builds, optional OLLVM
build.sh               # convenience wrapper (mint → build → strip → patch)
```
