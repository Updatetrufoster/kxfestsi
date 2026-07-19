#!/usr/bin/env python3
"""
patch_text_crc.py <elf>  --  bake the obfuscated AES key into the binary.

Run AFTER build + strip. It:
  1. parses program headers, finds the PT_LOAD segment with PF_X (the code),
  2. CRC32s that segment's file bytes [p_offset, p_offset+p_filesz),
  3. reads the real AES key from tools/.realkey (produced by gen_vm.py),
  4. computes stored[i] = realkey[i] XOR mask(crc)[i] and writes it into the
     16-byte slot right after the "VMPCK1__" magic (found by scanning, so it
     survives `strip` dropping section headers).

At run time protect.c recomputes the exec-segment CRC, rebuilds the same mask,
XORs it back to recover the key, and AES-CTR-decrypts the bytecode. A patched
.so yields a different CRC -> wrong key -> garbage bytecode -> the VM traps.
The key slot lives in a *data* segment, so writing it does not change the code
being CRC'd (no fixed point).
"""
import sys, struct, os

def crc32(data):
    crc = 0xFFFFFFFF
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = ((crc >> 1) ^ (0xEDB88320 if (crc & 1) else 0)) & 0xFFFFFFFF
    return crc ^ 0xFFFFFFFF

def derive(crc):   # MUST match derive_mask() in src/protect.c
    m = bytearray(16)
    for i in range(16):
        prod = crc * (i + 1)
        a = (crc >> ((i % 4) * 8)) & 0xFF
        b = i * 0x9E + 0x3B
        d = prod >> (i % 5)
        m[i] = (a ^ b ^ d) & 0xFF
    return m

def main(path):
    here = os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(here, ".realkey"), "rb") as f:
        realkey = f.read()
    assert len(realkey) == 16, ".realkey must be 16 bytes (re-run gen_vm.py)"

    with open(path, "rb") as f:
        elf = bytearray(f.read())
    assert elf[:4] == b"\x7fELF" and elf[4] == 2, "need a 64-bit ELF"
    en = "<" if elf[5] == 1 else ">"

    e_phoff  = struct.unpack_from(en + "Q", elf, 0x20)[0]
    e_phentsz= struct.unpack_from(en + "H", elf, 0x36)[0]
    e_phnum  = struct.unpack_from(en + "H", elf, 0x38)[0]

    PT_LOAD, PF_X = 1, 1
    seg = None
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsz
        p_type  = struct.unpack_from(en + "I", elf, off)[0]
        p_flags = struct.unpack_from(en + "I", elf, off + 4)[0]
        p_offset= struct.unpack_from(en + "Q", elf, off + 8)[0]
        p_filesz= struct.unpack_from(en + "Q", elf, off + 32)[0]
        if p_type == PT_LOAD and (p_flags & PF_X):
            seg = (p_offset, p_filesz); break
    assert seg, "no executable PT_LOAD segment found"
    crc = crc32(elf[seg[0]:seg[0] + seg[1]])

    mask = derive(crc)
    stored = bytes(realkey[i] ^ mask[i] for i in range(16))

    magic = b"VMPCK1__"
    idx = elf.find(magic)
    assert idx != -1, "VMPCK1__ magic not found (build with protect.c)"
    assert elf.find(magic, idx + 1) == -1, "magic found twice; make it unique"
    slot = idx + len(magic)
    elf[slot:slot + 16] = stored

    with open(path, "wb") as f:
        f.write(elf)
    print("[+] exec CRC 0x%08x -> AES key obfuscated & baked into %s (slot @ 0x%x)"
          % (crc, path, slot))

if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("usage: patch_text_crc.py <elf>"); sys.exit(1)
    main(sys.argv[1])
