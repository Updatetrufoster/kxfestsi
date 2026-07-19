/* vm.c -- tiny register-based VM interpreter.
 *
 * The opcode->handler mapping is randomized at build time (vm_program.h):
 * a 256-entry OP_MAP translates each stream byte to an internal op id, and
 * each real op has several alias bytes. Combined with dead-code injection
 * and a stream-encrypted blob, this raises the cost of statically recovering
 * the protected routine. It does NOT make it "impossible" -- a debugger can
 * still trace it. Use it to protect YOUR OWN software's license/core logic.
 */
#include "vm.h"
#include "vm_program.h"
#include "aes.h"
#include "obf.h"
#include <string.h>
#ifdef VMP_DIAG
#include <stdio.h>
#endif

#define NREG 8

/* internal op ids -- MUST match IDS{} in tools/gen_vm.py */
enum { ID_BOGUS=0, ID_HALT, ID_LOADI, ID_MOV, ID_ADD, ID_SUB, ID_MUL,
       ID_XOR, ID_AND, ID_LOADB, ID_CMP, ID_JMP, ID_JZ, ID_JNZ, ID_ADDI };

/* implemented in protect.c: rebuilds the AES key from the module's own
 * executable-segment CRC (patched code -> wrong key -> garbage -> trap). */
void vm_get_key(uint8_t key[16]);

static void decrypt_code(unsigned char *dst) {
    uint8_t key[16];
    vm_get_key(key);
    size_t n = sizeof(VM_CODE_ENC);
    for (size_t blk = 0; blk * 16 < n; blk++) {
        uint8_t ctr[16], ks[16];
        memcpy(ctr, VM_NONCE, 16);
        uint32_t v = ((uint32_t)ctr[12] << 24) | ((uint32_t)ctr[13] << 16) |
                     ((uint32_t)ctr[14] << 8)  |  (uint32_t)ctr[15];
        v += (uint32_t)blk;
        ctr[12] = (uint8_t)(v >> 24); ctr[13] = (uint8_t)(v >> 16);
        ctr[14] = (uint8_t)(v >> 8);  ctr[15] = (uint8_t)v;
        aes128_encrypt_block(key, ctr, ks);
        for (size_t j = 0; j < 16 && blk * 16 + j < n; j++)
            dst[blk * 16 + j] = (unsigned char)(VM_CODE_ENC[blk * 16 + j] ^ ks[j]);
    }
    memset(key, 0, sizeof(key));
}

static uint32_t rd_u32(const unsigned char *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static uint16_t rd_u16(const unsigned char *p) {
    return (uint16_t)(p[0] | (p[1] << 8));
}

OBF_CORE
int vm_check(const unsigned char *input, size_t len) {
    unsigned char code[sizeof(VM_CODE_ENC)];
    decrypt_code(code);
#ifdef VMP_DIAG
    { fprintf(stderr,"[vm] len=%zu code:", len);
      for (size_t i=0;i<sizeof(VM_CODE_ENC) && i<12;i++) fprintf(stderr," %02x",code[i]);
      fprintf(stderr,"\n"); }
#endif

    int64_t R[NREG];
    memset(R, 0, sizeof(R));
    R[6] = (int64_t)(intptr_t)input;   /* base pointer */
    R[7] = (int64_t)len;               /* length */
    int zf = 0;

    /* Guards so a tampered binary (wrong key -> garbage bytecode) fails closed
     * fast instead of looping forever, running off the end, or indexing R[]
     * out of bounds. RM masks register indices into [0,NREG). NEED checks that
     * n more code bytes are available before reading operands. */
    const size_t CODE_LEN = sizeof(VM_CODE_ENC);
    unsigned long fuel = 1000000;
    #define RM(x) ((x) & (NREG - 1))
    #define NEED(n) do { if (pc + (n) > CODE_LEN) return 0; } while (0)

    size_t pc = 0;
    for (;;) {
        if (fuel-- == 0) return 0;
        if (pc >= CODE_LEN) return 0;
        unsigned char id = VM_OP_MAP[code[pc++]];   /* alias byte -> op id */
        switch (id) {
        case ID_HALT:
            return (int)R[0];
        case ID_LOADI: {
            NEED(5); int d = RM(code[pc++]); uint32_t imm = rd_u32(code + pc); pc += 4;
            R[d] = (int64_t)(uint64_t)imm;   /* zero-extend: values unsigned */
            break; }
        case ID_MOV: {
            NEED(2); int d = RM(code[pc++]), s = RM(code[pc++]); R[d] = R[s]; break; }
        case ID_ADD: {
            NEED(3); int d = RM(code[pc++]), a = RM(code[pc++]), b = RM(code[pc++]); R[d] = R[a] + R[b]; break; }
        case ID_SUB: {
            NEED(3); int d = RM(code[pc++]), a = RM(code[pc++]), b = RM(code[pc++]); R[d] = R[a] - R[b]; break; }
        case ID_MUL: {
            NEED(3); int d = RM(code[pc++]), a = RM(code[pc++]), b = RM(code[pc++]); R[d] = R[a] * R[b]; break; }
        case ID_XOR: {
            NEED(3); int d = RM(code[pc++]), a = RM(code[pc++]), b = RM(code[pc++]); R[d] = R[a] ^ R[b]; break; }
        case ID_AND: {
            NEED(3); int d = RM(code[pc++]), a = RM(code[pc++]), b = RM(code[pc++]); R[d] = R[a] & R[b]; break; }
        case ID_LOADB: {
            NEED(3); int d = RM(code[pc++]), p = RM(code[pc++]), i = RM(code[pc++]);
            uintptr_t bp = (uintptr_t)R[p], ip = (uintptr_t)input;
            uint64_t idx = (uint64_t)R[i];
            /* reads must stay inside the input buffer, else (tamper) fail closed */
            if (bp < ip || bp - ip + idx >= (uint64_t)len) return 0;
            R[d] = (int64_t)((const unsigned char *)bp)[idx]; break; }
        case ID_CMP: {
            NEED(2); int a = RM(code[pc++]), b = RM(code[pc++]); zf = (R[a] == R[b]); break; }
        case ID_JMP:
            NEED(2); pc = rd_u16(code + pc); break;
        case ID_JZ: {
            NEED(2); uint16_t t = rd_u16(code + pc); pc += 2; if (zf)  pc = t; break; }
        case ID_JNZ: {
            NEED(2); uint16_t t = rd_u16(code + pc); pc += 2; if (!zf) pc = t; break; }
        case ID_ADDI: {
            NEED(6); int d = RM(code[pc++]), a = RM(code[pc++]); uint32_t imm = rd_u32(code + pc); pc += 4;
            R[d] = R[a] + (int64_t)(uint64_t)imm; break; }
        default:
            /* bogus/unknown id -> only reachable via tamper: fail closed */
            return 0;
        }
    }
    #undef RM
    #undef NEED
}
