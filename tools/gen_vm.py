#!/usr/bin/env python3
"""
gen_vm.py  --  the "魔改" / build-time generator for the VMP kit.

Every run mints a DIFFERENT virtual machine:
  * handler polymorphism : each op gets 1-3 RANDOM opcode bytes (OP_MAP)
  * dead-code / junk       : random unreachable bytes after jumps/HALT
  * AES-128-CTR bytecode   : encrypted with a random per-build key/nonce
  * key tied to integrity  : the AES key is NOT stored plainly; at run time it
    is reconstructed from the module's own executable-segment CRC, so patching
    the code yields a wrong key -> bytecode decrypts to garbage -> VM traps.

The real key is written to tools/.realkey (NOT compiled in); patch_text_crc.py
consumes it after build to bake the obfuscated key slot. Keep the ID numbers
and the AES/derive routines below in sync with src/vm.c / src/protect.c.
"""
import random, struct, os

# ---- the secret your program accepts (change to your own) --------------------
SECRET = b"S3cr3t-KEY-2024"

# ---- internal op IDs (MUST match the switch in src/vm.c) ---------------------
IDS = {"BOGUS":0, "HALT":1, "LOADI":2, "MOV":3, "ADD":4, "SUB":5, "MUL":6,
       "XOR":7, "AND":8, "LOADB":9, "CMP":10, "JMP":11, "JZ":12, "JNZ":13,
       "ADDI":14}
REAL = [m for m in IDS if m != "BOGUS"]

rnd = random.Random()                       # nondeterministic: new VM each build
KEY = rnd.randrange(1, 0xFFFFFFFF)          # hash key baked into bytecode

# assign each real op 1-3 distinct opcode bytes (aliases); rest stay BOGUS(0)
op_map = [0] * 256
aliases = {}
free = list(range(1, 256)); rnd.shuffle(free)
for m in REAL:
    picks = [free.pop() for _ in range(rnd.randint(1, 3))]
    aliases[m] = picks
    for b in picks: op_map[b] = IDS[m]
def pick(m): return rnd.choice(aliases[m])

def ref_hash(data, key):
    acc = 0
    for b in data:
        acc = ((acc * 31 + b) ^ key) & 0xFFFFFFFF
    return acc
TARGET = ref_hash(SECRET, KEY)

# ---- assembler --------------------------------------------------------------
code = bytearray(); labels = {}; fixups = []
def emit(*bs):
    for b in bs: code.append(b & 0xFF)
def op(m): emit(pick(m))
def reg(r): emit(r)
def imm32(v): code.extend(struct.pack("<I", v & 0xFFFFFFFF))
def label(n): labels[n] = len(code)
def jmp_to(m, n): op(m); fixups.append((len(code), n)); emit(0, 0)
def junk():
    for _ in range(rnd.randint(2, 6)): emit(rnd.randrange(256))

op("LOADI"); reg(0); imm32(0)
op("LOADI"); reg(1); imm32(0)
label("loop")
op("CMP"); reg(1); reg(7)
jmp_to("JZ", "end")
op("LOADB"); reg(2); reg(6); reg(1)
op("LOADI"); reg(3); imm32(31)
op("MUL"); reg(0); reg(0); reg(3)
op("ADD"); reg(0); reg(0); reg(2)
op("LOADI"); reg(4); imm32(KEY)
op("XOR"); reg(0); reg(0); reg(4)
op("LOADI"); reg(3); imm32(0xFFFFFFFF)
op("AND"); reg(0); reg(0); reg(3)
op("ADDI"); reg(1); reg(1); imm32(1)
jmp_to("JMP", "loop"); junk()
label("end")
op("LOADI"); reg(5); imm32(TARGET)
op("CMP"); reg(0); reg(5)
jmp_to("JNZ", "fail")
op("LOADI"); reg(0); imm32(1)
jmp_to("JMP", "done"); junk()
label("fail")
op("LOADI"); reg(0); imm32(0)
label("done")
op("HALT"); junk()

for pos, n in fixups:
    off = labels[n]; code[pos] = off & 0xFF; code[pos+1] = (off >> 8) & 0xFF

# ---- AES-128 (mirrors src/aes.c) -------------------------------------------
SBOX = bytes.fromhex(
"637c777bf26b6fc53001672bfed7ab76ca82c97dfa5947f0add4a2af9ca472c0"
"b7fd9326363ff7cc34a5e5f171d8311504c723c31896059a071280e2eb27b275"
"09832c1a1b6e5aa0523bd6b329e32f8453d100ed20fcb15b6acbbe394a4c58cf"
"d0efaafb434d338545f9027f503c9fa851a3408f929d38f5bcb6da2110fff3d2"
"cd0c13ec5f974417c4a77e3d645d197360814fdc222a908846eeb814de5e0bdb"
"e0323a0a4906245cc2d3ac629195e479e7c8376d8dd54ea96c56f4ea657aae08"
"ba78252e1ca6b4c6e8dd741f4bbd8b8a703eb5664803f60e613557b986c11d9e"
"e1f8981169d98e949b1e87e9ce5528df8ca1890dbfe6426841992d0fb054bb16")
def xtime(x): return ((x << 1) ^ (0x1b if x & 0x80 else 0)) & 0xFF
def key_expansion(key):
    rk = bytearray(key); rcon = 1
    for i in range(16, 176, 4):
        t = list(rk[i-4:i])
        if i % 16 == 0:
            t = [SBOX[t[1]] ^ rcon, SBOX[t[2]], SBOX[t[3]], SBOX[t[0]]]
            rcon = xtime(rcon)
        for j in range(4): rk.append(rk[i-16+j] ^ t[j])
    return rk
SR = [0,5,10,15,4,9,14,3,8,13,2,7,12,1,6,11]
def aes_block(key, blk):
    rk = key_expansion(key); s = [blk[i] ^ rk[i] for i in range(16)]
    for rnd_i in range(1, 11):
        s = [SBOX[x] for x in s]
        s = [s[SR[i]] for i in range(16)]
        if rnd_i != 10:
            for c in range(4):
                p = s[c*4:c*4+4]; h = p[0]^p[1]^p[2]^p[3]
                s[c*4+0] = p[0]^h^xtime(p[0]^p[1])
                s[c*4+1] = p[1]^h^xtime(p[1]^p[2])
                s[c*4+2] = p[2]^h^xtime(p[2]^p[3])
                s[c*4+3] = p[3]^h^xtime(p[3]^p[0])
        s = [s[i] ^ rk[rnd_i*16+i] for i in range(16)]
    return bytes(s)

def aes_ctr(key, nonce, data):
    out = bytearray(); n = len(data)
    for blk in range((n + 15) // 16):
        ctr = bytearray(nonce)
        v = struct.unpack(">I", ctr[12:16])[0]
        struct.pack_into(">I", ctr, 12, (v + blk) & 0xFFFFFFFF)
        ks = aes_block(key, ctr)
        for j in range(16):
            k = blk*16 + j
            if k < n: out.append(data[k] ^ ks[j])
    return bytes(out)

REALKEY = bytes(rnd.randrange(256) for _ in range(16))
NONCE   = bytes(rnd.randrange(256) for _ in range(16))
enc = aes_ctr(REALKEY, NONCE, code)

def crc32(data):
    crc = 0xFFFFFFFF
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = ((crc >> 1) ^ (0xEDB88320 if (crc & 1) else 0)) & 0xFFFFFFFF
    return crc ^ 0xFFFFFFFF
BLOB_CRC = crc32(enc)

# stash the real key for the post-build patcher (never compiled in)
os.makedirs("tools", exist_ok=True)
with open("tools/.realkey", "wb") as f:
    f.write(REALKEY)

def carr(name, data):
    return f"static const unsigned char {name}[{len(data)}] = {{{','.join(str(x) for x in data)}}};\n"

with open("src/vm_program.h", "w") as f:
    f.write("/* AUTO-GENERATED by tools/gen_vm.py -- re-run to remint */\n")
    f.write("#ifndef VM_PROGRAM_H\n#define VM_PROGRAM_H\n#include <stdint.h>\n\n")
    f.write(f"#define VM_CODE_CRC 0x{BLOB_CRC:08x}u\n\n")
    f.write(carr("VM_OP_MAP", op_map))
    f.write(carr("VM_NONCE", NONCE))
    f.write(carr("VM_CODE_ENC", enc))
    f.write("\n#endif\n")

print("[+] VM minted (AES-128-CTR, key tied to code integrity):")
print("    secret       :", SECRET.decode())
print("    op aliases   :", {m: [hex(x) for x in aliases[m]] for m in REAL})
print("    bytecode len :", len(code), "bytes (incl. junk)")
print("    realkey      -> tools/.realkey (consumed by patch_text_crc.py)")
