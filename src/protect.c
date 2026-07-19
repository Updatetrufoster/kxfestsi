/* protect.c -- run-time hardening layer around the virtualized routine.
 *
 *   anti_debug() : ptrace + TracerPid + parent-name + timing checks
 *   self_check() : CRC32 the bytecode blob vs a baked value (cheap)
 *   text_check() : CRC32 the mapped executable segment vs a value baked by
 *                  tools/patch_text_crc.py -> a patched .so refuses to run
 *   license_verify() : public entry; gates on all three, then runs the VM.
 *
 * Defense-in-depth deterrents for protecting YOUR OWN binary, not a
 * guarantee of "unbreakable". Inline/duplicate these across your real code.
 */
#define _GNU_SOURCE
#include "vm.h"
#include "vm_program.h"
#include "obf.h"
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <time.h>
#include <link.h>
#include <sys/ptrace.h>

/* Obfuscated AES key slot, baked by tools/patch_text_crc.py AFTER build+strip:
 *   stored[i] = realkey[i] XOR mask(exec-segment CRC)[i]
 * At run time we recompute the CRC, rebuild mask, and XOR back to get the key.
 * If anyone patches the code, the CRC differs -> wrong key -> the AES-CTR
 * bytecode decrypts to garbage -> the VM traps. Integrity is thus enforced
 * by *decryption*, not a skippable `if`. All-zero = "not patched yet" -> the
 * key is unknown and decryption fails, so you MUST run patch_text_crc.py
 * (build.sh does this automatically after strip).
 * Prefixed with a magic marker so the patcher can find it after `strip`. */
struct ck_t { char magic[8]; volatile unsigned char stored[16]; };
__attribute__((used, retain, section(".vmpck")))
struct ck_t g_ck = { {'V','M','P','C','K','1','_','_'},
                     {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0} };

static uint32_t crc32_buf(const unsigned char *p, size_t n, uint32_t crc) {
    crc = ~crc;
    for (size_t i = 0; i < n; i++) {
        crc ^= p[i];
        for (int b = 0; b < 8; b++)
            crc = (crc >> 1) ^ (0xEDB88320u & (uint32_t)(-(int)(crc & 1)));
    }
    return ~crc;
}

/* ---- anti-debug ---------------------------------------------------------- */
static int traced_via_status(void) {
    char buf[512];
    int fd = open("/proc/self/status", O_RDONLY);
    if (fd < 0) return 0;
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return 0;
    buf[n] = 0;
    char *t = strstr(buf, "TracerPid:");
    if (!t) return 0;
    t += 10; while (*t == ' ' || *t == '\t') t++;
    return *t != '0';
}

/* XOR-obfuscated keyword tables so tools can't grep the .so for "frida"/"gdb".
 * Decoded into a stack buffer only at compare time. XK must be 0x5A. */
#define XK 0x5A
static const char *deobf(const unsigned char *s, char *out, size_t cap) {
    size_t i = 0;
    for (; i + 1 < cap; i++) { char c = (char)(s[i] ^ XK); out[i] = c; if (!c) return out; }
    out[i] = 0; return out;
}
static int list_hit(const char *hay, const unsigned char *const *tab) {
    char tmp[32];
    for (int i = 0; tab[i]; i++)
        if (strstr(hay, deobf(tab[i], tmp, sizeof(tmp)))) return 1;
    return 0;
}

static int suspicious_parent(void) {
    char path[64], name[128];
    /* /proc/self/status "PPid:" then /proc/<ppid>/comm */
    int fd = open("/proc/self/stat", O_RDONLY);
    if (fd < 0) return 0;
    char sbuf[256]; ssize_t n = read(fd, sbuf, sizeof(sbuf) - 1); close(fd);
    if (n <= 0) return 0; sbuf[n] = 0;
    /* stat: pid (comm) state ppid ... -- ppid is the 4th field */
    char *p = strrchr(sbuf, ')'); if (!p) return 0; p++;
    long ppid = 0; if (sscanf(p, " %*c %ld", &ppid) != 1) return 0;
    snprintf(path, sizeof(path), "/proc/%ld/comm", ppid);
    fd = open(path, O_RDONLY); if (fd < 0) return 0;
    n = read(fd, name, sizeof(name) - 1); close(fd);
    if (n <= 0) return 0; name[n] = 0;
    static const unsigned char t0[]={0x3d,0x3e,0x38,0x5a},           /* gdb */
        t1[]={0x36,0x36,0x3e,0x38,0x5a},                             /* lldb */
        t2[]={0x29,0x2e,0x28,0x3b,0x39,0x3f,0x5a},                   /* strace */
        t3[]={0x36,0x2e,0x28,0x3b,0x39,0x3f,0x5a},                   /* ltrace */
        t4[]={0x3c,0x28,0x33,0x3e,0x3b,0x5a},                        /* frida */
        t5[]={0x3c,0x28,0x33,0x3e,0x3b,0x77,0x29,0x3f,0x28,0x2c,0x3f,0x28,0x5a}, /* frida-server */
        t6[]={0x33,0x3e,0x3b,0x5a},                                  /* ida */
        t7[]={0x28,0x3b,0x3e,0x3b,0x28,0x3f,0x68,0x5a},              /* radare2 */
        t8[]={0x28,0x68,0x5a};                                       /* r2 */
    static const unsigned char *const bad[] =
        {t0,t1,t2,t3,t4,t5,t6,t7,t8,0};
    return list_hit(name, bad);
}

static int maps_has_injector(void) {
    /* Frida/inline hooks leave tell-tale mappings. Low false-positive strings. */
    int fd = open("/proc/self/maps", O_RDONLY);
    if (fd < 0) return 0;
    char buf[4096]; int hit = 0; ssize_t n;
    static const unsigned char m0[]={0x3c,0x28,0x33,0x3e,0x3b,0x5a},  /* frida */
        m1[]={0x3d,0x2f,0x37,0x77,0x30,0x29,0x77,0x36,0x35,0x35,0x2a,0x5a}, /* gum-js-loop */
        m2[]={0x36,0x33,0x34,0x30,0x3f,0x39,0x2e,0x35,0x28,0x5a},     /* linjector */
        m3[]={0x3c,0x28,0x33,0x3e,0x3b,0x77,0x3b,0x3d,0x3f,0x34,0x2e,0x5a}, /* frida-agent */
        m4[]={0x3c,0x28,0x33,0x3e,0x3b,0x77,0x3d,0x3b,0x3e,0x3d,0x3f,0x2e,0x5a}; /* frida-gadget */
    static const unsigned char *const bad[] = {m0,m1,m2,m3,m4,0};
    while ((n = read(fd, buf, sizeof(buf) - 1)) > 0) {
        buf[n] = 0;
        if (list_hit(buf, bad)) { hit = 1; break; }
    }
    close(fd);
    return hit;
}

static int timing_anomaly(void) {
    struct timespec a, b;
    clock_gettime(CLOCK_MONOTONIC, &a);
    volatile uint64_t x = 0;
    for (int i = 0; i < 100000; i++) x += i;
    clock_gettime(CLOCK_MONOTONIC, &b);
    (void)x;
    long ns = (b.tv_sec - a.tv_sec) * 1000000000L + (b.tv_nsec - a.tv_nsec);
    return ns > 50000000L;   /* >50ms for 1e5 adds => single-stepped */
}

OBF_MAX
int anti_debug(void) {
    if (traced_via_status()) return 1;
    if (suspicious_parent())  return 1;
    if (maps_has_injector())  return 1;
    if (timing_anomaly())     return 1;
#ifndef VMP_NO_TRACEME
    static int did_traceme = 0;           /* TRACEME only sticks once */
    if (!did_traceme) {
        if (ptrace(PTRACE_TRACEME, 0, 0, 0) == -1) return 1;
        did_traceme = 1;
    }
#endif
    return 0;
}

/* ---- self integrity: bytecode blob (cheap first line) ------------------- */
int self_check(void) {
    uint32_t crc = crc32_buf(VM_CODE_ENC, sizeof(VM_CODE_ENC), 0);
    return crc == VM_CODE_CRC ? 0 : 1;    /* 1 = tampered */
}

/* ---- executable-segment CRC (used to derive the AES key) ---------------- */
struct seg_ctx { const void *anchor; uint32_t crc; int found; };

static int phdr_cb(struct dl_phdr_info *info, size_t sz, void *data) {
    (void)sz;
    struct seg_ctx *c = (struct seg_ctx *)data;
    for (int i = 0; i < info->dlpi_phnum; i++) {
        const ElfW(Phdr) *ph = &info->dlpi_phdr[i];
        if (ph->p_type != PT_LOAD || !(ph->p_flags & PF_X)) continue;
        uintptr_t base = (uintptr_t)info->dlpi_addr + ph->p_vaddr;
        uintptr_t end  = base + ph->p_memsz;
        if ((uintptr_t)c->anchor < base || (uintptr_t)c->anchor >= end) continue;
        c->crc = crc32_buf((const unsigned char *)base, ph->p_filesz, 0);
        c->found = 1;
        return 1;   /* stop iteration: this is our module */
    }
    return 0;
}

static uint32_t exec_crc(void) {
    struct seg_ctx c = { (const void *)&phdr_cb, 0, 0 };
    dl_iterate_phdr(phdr_cb, &c);
    return c.found ? c.crc : 0;
}

/* mask(crc)[i] -- MUST match derive() in tools/patch_text_crc.py */
static void derive_mask(uint32_t crc, unsigned char mask[16]) {
    for (int i = 0; i < 16; i++) {
        uint64_t prod = (uint64_t)crc * (uint32_t)(i + 1);
        uint32_t a = (crc >> ((i % 4) * 8)) & 0xFF;
        uint32_t b = (uint32_t)(i * 0x9E + 0x3B);
        uint32_t d = (uint32_t)(prod >> (i % 5));
        mask[i] = (unsigned char)((a ^ b ^ d) & 0xFF);
    }
}

/* rebuild the AES key: key = stored XOR mask(exec_crc). If not patched yet
 * (stored all-zero) fall back to stored[] verbatim so the kit runs. */
OBF_MAX
void vm_get_key(uint8_t key[16]) {
    int patched = 0;
    for (int i = 0; i < 16; i++) if (g_ck.stored[i]) { patched = 1; break; }
    if (!patched) { for (int i = 0; i < 16; i++) key[i] = 0; return; }
    unsigned char mask[16];
    derive_mask(exec_crc(), mask);
    for (int i = 0; i < 16; i++) key[i] = (uint8_t)(g_ck.stored[i] ^ mask[i]);
    /* Fold an injector check into the key itself (redundant with license_verify's
     * anti_debug, but there is no skippable branch here: with Frida/an injector
     * present the key is silently scrambled -> bytecode decrypts to garbage ->
     * the VM denies). Not traced_via_status(), which our own TRACEME trips. */
    if (maps_has_injector())
        for (int i = 0; i < 16; i++) key[i] ^= (uint8_t)(0xA5 + i);
}

/* ---- public entry (exported: the guard library's API) ------------------- */
__attribute__((visibility("default"))) OBF_MAX
int license_verify(const char *key) {
    if (!key) return 0;
#ifdef VMP_DIAG
    { uint8_t k[16]; vm_get_key(k);
      fprintf(stderr,"[diag] status=%d parent=%d maps=%d timing=%d crc=%08x "
              "self=%d key0=%02x\n", traced_via_status(), suspicious_parent(),
              maps_has_injector(), timing_anomaly(), exec_crc(), self_check(), k[0]); }
#endif
    if (anti_debug()) return 0;           /* fail closed under a debugger */
    if (self_check())  return 0;          /* fail closed if blob patched */
    return vm_check((const unsigned char *)key, strlen(key));
}
